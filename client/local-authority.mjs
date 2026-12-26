// Local authority helpers:
// 1. Validate local workspace ceiling configuration (defaultWorkspace or explicit local multi-root).
// 2. Strictly narrow remote sync_config workspaces inside the local ceiling (fail-closed, empty preserved,
//    rejecting invalid/empty/alias/symlink-escape entries and never relaxing local readOnly/write fences).
// 3. Parse local-only host command and project diagnostics authorization settings.
// 4. Verify out-of-band top-level RPC approvalContext envelopes for mandatory-approval tools.

import path from "node:path";
import { hasWindowsAdsColon } from "../shared/sensitive.mjs";
import {
  MAX_WORKSPACE_GLOBS,
  checkWorkspaceWritePolicy,
  normalizeWorkspaceGlob,
  sanitizeWorkspaceGlobList,
} from "../shared/workspace-policy.mjs";

export const APPROVAL_ID_RE = /^apr_[A-Za-z0-9_-]{6,64}$/;
export const MAX_APPROVAL_PROOF_AGE_MS = 5 * 60 * 1000;
export const MAX_CONSUMED_APPROVAL_IDS = 500;
const MAX_PENDING_APPROVAL_AGE_MS = 15 * 60 * 1000;
const CTRL_CHAR_RE = /[\u0000-\u001F\u007F]/;
const WIN_DEVICE_PREFIX_RE = /^(?:\\\\[?.]\\|\/\/[?.]\/)/;

function isWin() {
  return process.platform === "win32";
}

function normalizePosixForCompare(p) {
  let s = String(p || "").replace(/\\/g, "/");
  if (s.length > 1 && !/^[a-zA-Z]:\/$/.test(s)) {
    s = s.replace(/\/+$/, "");
  }
  return isWin() ? s.toLowerCase() : s;
}

function computeRelativeUnderRoot(targetPath, rootPath) {
  const t = normalizePosixForCompare(targetPath);
  const r = normalizePosixForCompare(rootPath);
  if (t === r) return "";
  const prefix = r.endsWith("/") ? r : `${r}/`;
  if (!t.startsWith(prefix)) return null;
  return t.slice(prefix.length);
}

function hasWindowsTrailingDotOrSpace(rawPath) {
  const parts = String(rawPath || "").split(/[\\/]+/);
  for (let i = 0; i < parts.length; i++) {
    const seg = parts[i];
    if (!seg) continue;
    if (i === 0 && /^[a-zA-Z]:$/.test(seg)) continue;
    if (seg === "." || seg === "..") continue;
    if (/[ .]$/.test(seg)) return true;
  }
  return false;
}

function validateWorkspacePathSyntax(rawPath, { allowDotDot = false } = {}) {
  if (typeof rawPath !== "string") {
    return { ok: false, reason: "path must be a string" };
  }
  if (!rawPath || rawPath.trim() === "") {
    return { ok: false, reason: "workspace path must not be empty" };
  }
  if (rawPath !== rawPath.trim()) {
    return { ok: false, reason: "workspace path must not contain leading or trailing whitespace" };
  }
  if (CTRL_CHAR_RE.test(rawPath)) {
    return { ok: false, reason: "workspace path contains forbidden control characters" };
  }
  if (WIN_DEVICE_PREFIX_RE.test(rawPath)) {
    return { ok: false, reason: "Windows device namespace prefix is forbidden" };
  }
  if (isWin() && hasWindowsAdsColon(rawPath)) {
    return { ok: false, reason: "NTFS alternate data stream (ADS) path is forbidden" };
  }
  if (isWin() && hasWindowsTrailingDotOrSpace(rawPath)) {
    return { ok: false, reason: "Windows trailing dot/space alias segment is forbidden" };
  }
  if (!path.isAbsolute(rawPath)) {
    return { ok: false, reason: "workspace path must be an absolute path" };
  }
  if (!allowDotDot) {
    const segs = rawPath.split(/[\\/]+/);
    if (segs.includes("..")) {
      return { ok: false, reason: "workspace path must not contain '..' traversal segments" };
    }
  }
  return { ok: true, rawPath };
}

export function parseStrictLocalBoolean(value, fieldName = "option") {
  if (typeof value === "boolean") return value;
  if (typeof value === "string") {
    const norm = value.trim().toLowerCase();
    if (norm === "true" || norm === "1" || norm === "yes" || norm === "on") return true;
    if (norm === "false" || norm === "0" || norm === "no" || norm === "off") return false;
  }
  throw new Error(`Invalid boolean value for '${fieldName}': ${JSON.stringify(value)}`);
}

export function hasExplicitLocalOption(args, key) {
  return Boolean(args && Object.prototype.hasOwnProperty.call(args, key) && args[key] !== undefined);
}

export function resolveLocalAuthorityOptions({ args = {}, cfg = {} } = {}) {
  const disableHostCommands = hasExplicitLocalOption(args, "disable-host-commands")
    ? parseStrictLocalBoolean(args["disable-host-commands"], "--disable-host-commands")
    : hasExplicitLocalOption(args, "disableHostCommands")
      ? parseStrictLocalBoolean(args.disableHostCommands, "disableHostCommands")
      : Object.prototype.hasOwnProperty.call(cfg, "disableHostCommands")
        ? parseStrictLocalBoolean(cfg.disableHostCommands, "config.disableHostCommands")
        : false;

  const allowProjectDiagnostics = hasExplicitLocalOption(args, "allow-project-diagnostics")
    ? parseStrictLocalBoolean(args["allow-project-diagnostics"], "--allow-project-diagnostics")
    : hasExplicitLocalOption(args, "allowProjectDiagnostics")
      ? parseStrictLocalBoolean(args.allowProjectDiagnostics, "allowProjectDiagnostics")
      : Object.prototype.hasOwnProperty.call(cfg, "allowProjectDiagnostics")
        ? parseStrictLocalBoolean(cfg.allowProjectDiagnostics, "config.allowProjectDiagnostics")
        : false;

  return {
    disableHostCommands,
    allowProjectDiagnostics,
  };
}

function validateStrictGlobList(rawList, fieldName) {
  if (rawList === undefined) return { ok: true, globs: [] };
  if (!Array.isArray(rawList)) {
    return { ok: false, reason: `${fieldName} must be an array of glob strings` };
  }
  if (rawList.length > MAX_WORKSPACE_GLOBS) {
    return { ok: false, reason: `${fieldName} exceeds maximum count (${MAX_WORKSPACE_GLOBS})` };
  }
  const seen = new Set();
  const globs = [];
  for (let i = 0; i < rawList.length; i++) {
    const item = rawList[i];
    if (typeof item !== "string") {
      return { ok: false, reason: `${fieldName}[${i}] must be a non-empty string` };
    }
    const norm = normalizeWorkspaceGlob(item);
    if (!norm) {
      return { ok: false, reason: `${fieldName}[${i}] is empty or invalid` };
    }
    if (!seen.has(norm)) {
      seen.add(norm);
      globs.push(norm);
    }
  }
  return { ok: true, globs };
}

function validateStrictWorkspaceFields(raw, { requirePathSyntax = true } = {}) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return { ok: false, reason: "workspace entry must be a plain object" };
  }
  if (requirePathSyntax) {
    const syntax = validateWorkspacePathSyntax(raw.path, { allowDotDot: false });
    if (!syntax.ok) return syntax;
  }
  if (raw.enabled !== undefined && typeof raw.enabled !== "boolean") {
    return { ok: false, reason: "enabled must be a boolean" };
  }
  if (raw.readOnly !== undefined && typeof raw.readOnly !== "boolean") {
    return { ok: false, reason: "readOnly must be a boolean" };
  }
  const allowRes = validateStrictGlobList(raw.allowedWriteGlobs, "allowedWriteGlobs");
  if (!allowRes.ok) return allowRes;
  const forbidRes = validateStrictGlobList(raw.forbiddenPaths, "forbiddenPaths");
  if (!forbidRes.ok) return forbidRes;
  return {
    ok: true,
    entry: {
      path: raw.path,
      enabled: raw.enabled === undefined ? true : raw.enabled,
      readOnly: raw.readOnly === undefined ? false : raw.readOnly,
      allowedWriteGlobs: allowRes.globs,
      forbiddenPaths: forbidRes.globs,
    },
  };
}

export function freezeWorkspaceEntries(entries) {
  return Object.freeze(
    (entries || []).map((w) =>
      Object.freeze({
        path: String(w.path),
        enabled: w.enabled !== false,
        readOnly: Boolean(w.readOnly),
        allowedWriteGlobs: Object.freeze([...(w.allowedWriteGlobs || [])]),
        forbiddenPaths: Object.freeze([...(w.forbiddenPaths || [])]),
      })
    )
  );
}

export async function validateLocalWorkspaceEntries(rawEntries, resolveCanonicalPath) {
  if (!Array.isArray(rawEntries)) {
    return {
      entries: [],
      rejected: [{ index: -1, reason: "local workspaces configuration must be an array" }],
    };
  }
  const entries = [];
  const rejected = [];
  for (let i = 0; i < rawEntries.length; i++) {
    const raw = rawEntries[i];
    const strict = validateStrictWorkspaceFields(raw, { requirePathSyntax: true });
    if (!strict.ok) {
      rejected.push({
        index: i,
        path: raw && typeof raw === "object" && typeof raw.path === "string" ? raw.path : "",
        reason: strict.reason,
      });
      continue;
    }
    const resolvedPath = path.resolve(strict.entry.path);
    let realRoot;
    try {
      realRoot = await resolveCanonicalPath(resolvedPath);
    } catch (err) {
      rejected.push({ index: i, path: raw.path, reason: err?.message || "failed to resolve canonical path" });
      continue;
    }
    entries.push({ ...strict.entry, path: resolvedPath, resolvedPath, realRoot });
  }
  return { entries, rejected };
}

function mergeSameDepthLocalMatch(group) {
  const forbiddenSet = new Set();
  for (const g of group) {
    for (const fp of g.forbiddenPaths || []) forbiddenSet.add(fp);
  }
  const nonEmptyAllows = group.map((g) => g.allowedWriteGlobs || []).filter((arr) => arr.length > 0);
  let allowedWriteGlobs = [];
  if (nonEmptyAllows.length === 1) {
    allowedWriteGlobs = [...nonEmptyAllows[0]];
  } else if (nonEmptyAllows.length > 1) {
    let intersect = new Set(nonEmptyAllows[0]);
    for (let i = 1; i < nonEmptyAllows.length; i++) {
      const nextSet = new Set(nonEmptyAllows[i]);
      intersect = new Set([...intersect].filter((x) => nextSet.has(x)));
    }
    allowedWriteGlobs = intersect.size > 0 ? [...intersect] : ["__never_match_empty_intersection__"];
  }
  return {
    path: group[0].path,
    realRoot: group[0].realRoot,
    readOnly: group.some((g) => Boolean(g.readOnly)),
    forbiddenPaths: [...forbiddenSet],
    allowedWriteGlobs,
  };
}

function mergeUniqueGlobsPrioritizingLocal(localGlobs, remoteGlobs) {
  const out = [];
  const seen = new Set();
  for (const item of [...sanitizeWorkspaceGlobList(localGlobs), ...sanitizeWorkspaceGlobList(remoteGlobs)]) {
    if (!seen.has(item)) {
      seen.add(item);
      out.push(item);
    }
  }
  return out;
}

/**
 * Narrow remote sync_config workspaces strictly within the pre-configured local ceiling.
 * - Preserves an empty array `[]` as zero access.
 * - Rejects invalid shapes, empty roots, non-absolute/traversal/ADS/device paths,
 *   unexpected aliases (e.g. Windows 8.3 short names or internal symlink redirects),
 *   and symlink/junction escapes outside local real roots.
 * - Never relaxes local readOnly, forbiddenPaths, or allowedWriteGlobs.
 * - Injects stricter nested local ceiling entries so projected policies reflect them too.
 * Note: Callers MUST still pass `ceilingWorkspaces` into sandbox checks for defense in depth.
 */
export async function narrowWorkspacesToLocalCeiling(rawRemoteWorkspaces, localCeilingEntries, resolveCanonicalPath) {
  if (!Array.isArray(rawRemoteWorkspaces)) {
    return {
      valid: false,
      entries: null,
      rejected: [{ index: -1, reason: "remote workspaces must be an array" }],
      clampedCount: 0,
    };
  }
  if (rawRemoteWorkspaces.length === 0) {
    return { valid: true, entries: [], rejected: [], clampedCount: 0 };
  }

  const localEnabled = [];
  for (const loc of localCeilingEntries || []) {
    if (!loc || loc.enabled === false) continue;
    const syntax = validateWorkspacePathSyntax(loc.path, { allowDotDot: false });
    if (!syntax.ok) continue;
    const resolvedPath = loc.resolvedPath ? path.resolve(loc.resolvedPath) : path.resolve(syntax.rawPath);
    const realRoot = loc.realRoot || (await resolveCanonicalPath(resolvedPath));
    localEnabled.push({
      path: resolvedPath,
      resolvedPath,
      realRoot,
      enabled: true,
      readOnly: Boolean(loc.readOnly),
      allowedWriteGlobs: sanitizeWorkspaceGlobList(loc.allowedWriteGlobs),
      forbiddenPaths: sanitizeWorkspaceGlobList(loc.forbiddenPaths),
    });
  }

  const entries = [];
  const rejected = [];
  let clampedCount = 0;

  if (localEnabled.length === 0) {
    for (let i = 0; i < rawRemoteWorkspaces.length; i++) {
      const r = rawRemoteWorkspaces[i];
      rejected.push({
        index: i,
        path: r && typeof r.path === "string" ? r.path : "",
        reason: "local workspace ceiling is empty; remote cannot enable any root",
      });
    }
    return { valid: true, entries: [], rejected, clampedCount: 0 };
  }

  const injectedNestedKeys = new Set();

  for (let i = 0; i < rawRemoteWorkspaces.length; i++) {
    const raw = rawRemoteWorkspaces[i];
    const strict = validateStrictWorkspaceFields(raw, { requirePathSyntax: true });
    if (!strict.ok) {
      rejected.push({
        index: i,
        path: raw && typeof raw === "object" && typeof raw.path === "string" ? raw.path : "",
        reason: strict.reason,
      });
      continue;
    }

    const remResolved = path.resolve(strict.entry.path);
    let remReal;
    try {
      remReal = await resolveCanonicalPath(remResolved);
    } catch (err) {
      rejected.push({ index: i, path: raw.path, reason: err?.message || "failed to resolve canonical path" });
      continue;
    }

    const clean = { ...strict.entry, path: remReal };

    const validMatches = [];
    let sawAliasMismatch = false;
    for (const loc of localEnabled) {
      const relReal = computeRelativeUnderRoot(remReal, loc.realRoot);
      if (relReal === null) continue;
      const relLexFromResolved = computeRelativeUnderRoot(remResolved, loc.resolvedPath);
      const relLexFromReal = computeRelativeUnderRoot(remResolved, loc.realRoot);
      const relLex = relLexFromResolved !== null ? relLexFromResolved : relLexFromReal;
      if (relLex === null || relLex !== relReal) {
        sawAliasMismatch = true;
        continue;
      }
      validMatches.push({ loc, relReal });
    }

    if (validMatches.length === 0) {
      rejected.push({
        index: i,
        path: raw.path,
        reason: sawAliasMismatch
          ? "unexpected workspace alias or symlink redirect inside local ceiling"
          : "workspace path escapes local ceiling (outside allowed root or symlink escape)",
      });
      continue;
    }

    if (!clean.enabled) {
      entries.push({
        path: remReal,
        enabled: false,
        readOnly: true,
        allowedWriteGlobs: [],
        forbiddenPaths: clean.forbiddenPaths,
      });
      continue;
    }

    // Deepest matching local ceiling root governs baseline restrictions.
    let maxRootLen = -1;
    for (const m of validMatches) {
      const len = normalizePosixForCompare(m.loc.realRoot).length;
      if (len > maxRootLen) maxRootLen = len;
    }
    const deepest = validMatches.filter((m) => normalizePosixForCompare(m.loc.realRoot).length === maxRootLen);
    const localGov = mergeSameDepthLocalMatch(deepest.map((m) => m.loc));
    const localSubVerdict = checkWorkspaceWritePolicy(remReal, localEnabled, { caseInsensitive: isWin() });
    const forceReadOnly = localGov.readOnly || localSubVerdict.code === "WORKSPACE_READONLY";

    let nextReadOnly = clean.readOnly;
    if (forceReadOnly && !nextReadOnly) {
      nextReadOnly = true;
      clampedCount++;
    }

    const relToGov = deepest[0].relReal;
    const isExactGovRoot = relToGov === "";
    const nextForbidden = isExactGovRoot
      ? mergeUniqueGlobsPrioritizingLocal(localGov.forbiddenPaths, clean.forbiddenPaths)
      : [...clean.forbiddenPaths];
    if (isExactGovRoot && localGov.forbiddenPaths.length > 0 && clean.forbiddenPaths.length === 0) {
      clampedCount++;
    }

    let nextAllowed = clean.allowedWriteGlobs;
    if (localGov.allowedWriteGlobs.length > 0 && nextAllowed.length === 0) {
      if (isExactGovRoot) {
        nextAllowed = [...localGov.allowedWriteGlobs];
        clampedCount++;
      } else if (localSubVerdict.code === "FORBIDDEN_PATH") {
        // Directory name itself matches a forbidden rule; clamp to readOnly.
        // For OUTSIDE_WRITE_FENCE on the directory path itself (e.g. parent glob 'sub/**' vs subdir 'sub'),
        // do not falsely lock out allowed child files; sandbox.mjs still enforces localGov.allowedWriteGlobs per file.
        nextReadOnly = true;
        clampedCount++;
      }
    }

    entries.push({
      path: remReal,
      enabled: true,
      readOnly: nextReadOnly,
      allowedWriteGlobs: nextAllowed,
      forbiddenPaths: nextForbidden,
    });

    // Only project strictly nested local readOnly entries (readOnly:true can only tighten, never shadow remote allow-globs).
    // Non-readOnly nested local forbiddenPaths/allowedWriteGlobs are enforced independently via ceilingWorkspaces in sandbox.mjs.
    for (const loc of localEnabled) {
      if (!loc.readOnly) continue;
      const subRel = computeRelativeUnderRoot(loc.realRoot, remReal);
      if (subRel === null || subRel === "") continue;
      const key = normalizePosixForCompare(loc.realRoot);
      if (injectedNestedKeys.has(key)) continue;
      injectedNestedKeys.add(key);
      entries.push({
        path: loc.realRoot,
        enabled: true,
        readOnly: true,
        allowedWriteGlobs: [],
        forbiddenPaths: loc.forbiddenPaths,
      });
    }
  }

  return { valid: true, entries, rejected, clampedCount };
}

/**
 * Prune only expired approval replay entries (monotonic clock).
 * Unexpired entries are NEVER evicted.
 */
export function pruneExpiredApprovalIds(consumedMap, nowMonoMs = performance.now()) {
  if (!(consumedMap instanceof Map)) return 0;
  let pruned = 0;
  for (const [id, expiresAtMonoMs] of consumedMap.entries()) {
    if (!Number.isFinite(expiresAtMonoMs) || expiresAtMonoMs <= nowMonoMs) {
      consumedMap.delete(id);
      pruned++;
    }
  }
  return pruned;
}

/**
 * Record an approvalId with monotonic expiry.
 * Never evicts unexpired entries; fails closed when capacity is exhausted by unexpired entries.
 */
export function recordConsumedApprovalId(
  consumedMap,
  approvalId,
  expiresAtMonoMs,
  { maxSize = MAX_CONSUMED_APPROVAL_IDS, nowMonoMs = performance.now() } = {}
) {
  if (!(consumedMap instanceof Map) || !approvalId) {
    return { ok: false, error: "Invalid replay ledger state." };
  }
  pruneExpiredApprovalIds(consumedMap, nowMonoMs);
  if (consumedMap.has(approvalId)) {
    return { ok: false, error: `Approval '${approvalId}' has already been consumed and cannot be replayed.` };
  }
  const cap = Number.isInteger(maxSize) && maxSize > 0 ? maxSize : MAX_CONSUMED_APPROVAL_IDS;
  if (consumedMap.size >= cap) {
    return {
      ok: false,
      error: `Approval replay ledger is full (${consumedMap.size}/${cap} unexpired entries); refusing new authorization until existing entries expire.`,
    };
  }
  const exp = Number.isFinite(expiresAtMonoMs) && expiresAtMonoMs > nowMonoMs
    ? expiresAtMonoMs
    : nowMonoMs + MAX_APPROVAL_PROOF_AGE_MS;
  consumedMap.set(approvalId, exp);
  return { ok: true };
}

/**
 * Verify an out-of-band top-level RPC approvalContext envelope against local route identity
 * and clock-skew-safe TTL bounds (never comparing Worker wall clock to local Date.now()).
 * Note: This envelope is NOT cryptographically signed by a separate local secret; it defends
 * against model-forged args, route confusion, older Worker omission, clock skew, stale task
 * epochs, and same-process replays within the unexpired retention window.
 */
export function verifyApprovalContextEnvelope({
  approvalCtx,
  expectedToolName = "",
  allowedToolNames = null,
  expectedServerId = "",
  expectedEngine = "",
  consumedApprovalIds = null,
  receivedAtMonoMs = null,
  nowMonoMs = null,
  maxConsumedIds = MAX_CONSUMED_APPROVAL_IDS,
  requireProof = true,
  requireEngine = true,
  requireIssuedTtlMs = true,
  consume = false,
} = {}) {
  const hasCtx = approvalCtx !== undefined && approvalCtx !== null;
  if (!requireProof && !hasCtx) {
    return { ok: true, skipped: true, approvalId: "", expiresAtMonoMs: 0 };
  }
  const label = expectedToolName || "(unknown)";
  if (!hasCtx || typeof approvalCtx !== "object" || Array.isArray(approvalCtx)) {
    return {
      ok: false,
      error: `Tool '${label}' requires a verified out-of-band human approval envelope from the gateway (incompatible or older Worker rejected).`,
    };
  }

  const aid = typeof approvalCtx.approvalId === "string" ? approvalCtx.approvalId.trim() : "";
  if (!APPROVAL_ID_RE.test(aid)) {
    return { ok: false, error: `Invalid or missing approvalId in approval envelope for '${label}'.` };
  }

  const nowMono = Number.isFinite(nowMonoMs) ? nowMonoMs : performance.now();
  const cap = Number.isInteger(maxConsumedIds) && maxConsumedIds > 0 ? maxConsumedIds : MAX_CONSUMED_APPROVAL_IDS;
  if (consumedApprovalIds instanceof Map) {
    pruneExpiredApprovalIds(consumedApprovalIds, nowMono);
    if (consumedApprovalIds.has(aid)) {
      return { ok: false, error: `Approval '${aid}' has already been consumed and cannot be replayed.` };
    }
    if (consumedApprovalIds.size >= cap) {
      return {
        ok: false,
        error: `Approval replay ledger is full (${consumedApprovalIds.size}/${cap} unexpired entries); refusing new authorization until existing entries expire.`,
      };
    }
  } else if (consumedApprovalIds !== null) {
    return { ok: false, error: "Invalid approval replay ledger configuration." };
  }

  const proofTool = typeof approvalCtx.toolName === "string" ? approvalCtx.toolName.trim() : "";
  const validToolSet =
    allowedToolNames instanceof Set
      ? allowedToolNames
      : new Set(expectedToolName ? [expectedToolName] : []);
  if (!proofTool || validToolSet.size === 0 || !validToolSet.has(proofTool)) {
    return {
      ok: false,
      error: `Approval '${aid}' toolName '${proofTool}' does not match '${label}'.`,
    };
  }

  const proofServerId = typeof approvalCtx.serverId === "string" ? approvalCtx.serverId.trim() : "";
  if (!proofServerId || (expectedServerId && proofServerId !== expectedServerId)) {
    return {
      ok: false,
      error: `Approval '${aid}' serverId '${proofServerId}' does not match local server '${expectedServerId}'.`,
    };
  }

  const proofEngine = typeof approvalCtx.engine === "string" ? approvalCtx.engine.trim() : "";
  if (requireEngine) {
    if (!proofEngine || (expectedEngine && proofEngine !== expectedEngine)) {
      return {
        ok: false,
        error: `Approval '${aid}' engine '${proofEngine}' does not match expected engine '${expectedEngine}'.`,
      };
    }
  } else if (approvalCtx.engine !== undefined && proofEngine !== expectedEngine) {
    return {
      ok: false,
      error: `Approval '${aid}' engine '${String(approvalCtx.engine)}' is not '${expectedEngine}'.`,
    };
  }

  const approvedAt = Number(approvalCtx.approvedAt);
  const expiresAt = Number(approvalCtx.expiresAt);
  if (!Number.isFinite(approvedAt) || approvedAt <= 0) {
    return { ok: false, error: `Approval '${aid}' has an invalid approvedAt timestamp.` };
  }
  if (!Number.isFinite(expiresAt) || expiresAt <= approvedAt) {
    return { ok: false, error: `Approval '${aid}' has an invalid or missing expiresAt bound.` };
  }
  if (approvalCtx.requestedAt !== undefined) {
    const requestedAt = Number(approvalCtx.requestedAt);
    if (!Number.isFinite(requestedAt) || requestedAt <= 0 || approvedAt < requestedAt) {
      return { ok: false, error: `Approval '${aid}' has inconsistent requestedAt/approvedAt timestamps.` };
    }
    if (approvedAt - requestedAt > MAX_PENDING_APPROVAL_AGE_MS) {
      return { ok: false, error: `Approval '${aid}' exceeded maximum pending approval age.` };
    }
  }

  const workerRef = approvalCtx.workerNow !== undefined ? Number(approvalCtx.workerNow) : approvedAt;
  if (!Number.isFinite(workerRef) || workerRef <= 0) {
    return { ok: false, error: `Approval '${aid}' has an invalid workerNow timestamp.` };
  }
  const remainingByExpiresAt = expiresAt - workerRef;
  if (requireIssuedTtlMs && (approvalCtx.issuedTtlMs === undefined || approvalCtx.issuedTtlMs === null)) {
    return { ok: false, error: `Approval '${aid}' is missing required issuedTtlMs field.` };
  }
  const issuedTtlMs =
    approvalCtx.issuedTtlMs !== undefined && approvalCtx.issuedTtlMs !== null
      ? Number(approvalCtx.issuedTtlMs)
      : remainingByExpiresAt;
  if (!Number.isFinite(remainingByExpiresAt) || !Number.isFinite(issuedTtlMs) || issuedTtlMs <= 0) {
    return { ok: false, error: `Approval '${aid}' has invalid TTL fields.` };
  }

  const effectiveTtlMs = Math.min(remainingByExpiresAt, issuedTtlMs);
  if (effectiveTtlMs <= 0 || effectiveTtlMs > MAX_APPROVAL_PROOF_AGE_MS) {
    return {
      ok: false,
      error: `Approval '${aid}' expired or exceeded maximum validity window (ttlMs=${effectiveTtlMs}).`,
    };
  }
  const baseMono = Number.isFinite(receivedAtMonoMs) ? receivedAtMonoMs : nowMono;
  const queueDelayMs = Math.max(0, nowMono - baseMono);
  if (effectiveTtlMs - queueDelayMs <= 0) {
    return {
      ok: false,
      error: `Approval '${aid}' expired while waiting in local serial queue (ttlMs=${effectiveTtlMs}, waitedMs=${Math.round(queueDelayMs)}).`,
    };
  }

  const expiresAtMonoMs = baseMono + effectiveTtlMs;
  if (consume && consumedApprovalIds instanceof Map) {
    const rec = recordConsumedApprovalId(consumedApprovalIds, aid, expiresAtMonoMs, {
      maxSize: cap,
      nowMonoMs: nowMono,
    });
    if (!rec.ok) return rec;
  }
  return { ok: true, approvalId: aid, expiresAtMonoMs };
}

const VALID_PREFLIGHT_MODES = new Set(["off", "json", "json-js"]);

export function normalizePreflightMode(value) {
  if (value === undefined) return "off";
  if (typeof value !== "string" || !VALID_PREFLIGHT_MODES.has(value)) {
    throw new Error("[PREFLIGHT] invalid preflightEdits mode");
  }
  return value;
}

export function resolvePreflightMode(stateValue, liveValue) {
  const hasState = stateValue !== undefined;
  const hasLive = liveValue !== undefined;
  const stateMode = hasState ? normalizePreflightMode(stateValue) : "off";
  const liveMode = hasLive ? normalizePreflightMode(liveValue) : "off";
  if (hasState && hasLive && stateMode !== liveMode) {
    throw new Error("[PREFLIGHT] preflightEdits policy changed");
  }
  return hasLive ? liveMode : stateMode;
}
