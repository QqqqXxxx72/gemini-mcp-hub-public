// Pre-write candidate buffer validation for write_file, edit_file, and edit_files_batch (role: tx).
// Dynamically imported ONLY when local state.preflightEdits is "json" or "json-js".
// Strictly validates candidate bytes in memory before checkpoints or disk writes:
// - Zero raw source code, parser error text, absolute paths, hashes, or config values in error messages.
// - Single 15s serial budget per batch with pre/post-await abort and live-policy checks.

import path from "node:path";
import { hasWindowsAdsColon } from "../shared/sensitive.mjs";
import { normalizePreflightMode } from "./local-authority.mjs";
import { getEnabledRoots } from "./sandbox.mjs";

const MAX_JSON_PREFLIGHT_BYTES = 2 * 1024 * 1024;
const MAX_JS_PREFLIGHT_BYTES = 262_144;
const BATCH_PREFLIGHT_BUDGET_MS = 15_000;
const JS_EXTS = new Set([".js", ".cjs", ".mjs"]);
const SYNTAX_LINE_RE = /^\[stdin\]:([1-9][0-9]{0,8})(?:\r?\n|$)/;
const UTF8_STRICT_DECODER = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

let _testJsChecker = null;

export function _setEditPreflightJsCheckerForTest(fn) {
  _testJsChecker = typeof fn === "function" ? fn : null;
}

function preflightError(tag, reason) {
  return new Error(tag ? `[PREFLIGHT] ${tag}: ${reason}` : `[PREFLIGHT] ${reason}`);
}

export function validatePreflightMode(raw) {
  return normalizePreflightMode(raw);
}

function hasSuspiciousTrailingAlias(rawPath) {
  const parts = String(rawPath || "").split(/[\\/]+/);
  for (let i = 0; i < parts.length; i++) {
    const seg = parts[i];
    if (!seg) continue;
    if (i === 0 && /^[A-Za-z]:$/.test(seg)) continue;
    if (seg === "." || seg === "..") continue;
    if (/[ .]$/.test(seg)) return true;
  }
  return false;
}

function classifyCandidateExt(rawPath, filePath, tag) {
  if (typeof rawPath !== "string" || !rawPath.trim() || typeof filePath !== "string" || !filePath.trim()) {
    throw preflightError(tag, "invalid candidate path");
  }
  if (hasWindowsAdsColon(rawPath) || hasWindowsAdsColon(filePath) || hasSuspiciousTrailingAlias(rawPath)) {
    throw preflightError(tag, "suspicious path alias rejected");
  }
  const extRaw = path.extname(rawPath).toLowerCase();
  const extReal = path.extname(filePath).toLowerCase();
  if (extRaw !== extReal) {
    throw preflightError(tag, "path extension alias mismatch");
  }
  return extReal;
}

function readSyntaxConfigSig(cfg) {
  if (!cfg || typeof cfg !== "object") return null;
  return JSON.stringify([
    typeof cfg.helperPath === "string" ? cfg.helperPath : "",
    typeof cfg.sha256 === "string" ? cfg.sha256 : "",
  ]);
}

function assertBudgetAndPolicy(
  tag,
  expectedMode,
  deadlineMonoMs,
  signal,
  getLiveState,
  initialRootsSig,
  initialCeilingSig,
  initHasLivePreflightField,
  initSyntaxCfgSig
) {
  if (signal?.aborted) {
    throw preflightError(tag, "cancelled");
  }
  if (performance.now() >= deadlineMonoMs) {
    throw preflightError(tag, "timed out");
  }
  const live = typeof getLiveState === "function" ? getLiveState() : null;
  if (live) {
    if (live.policyInvalidated) {
      throw preflightError(tag, "policy invalidated");
    }
    if (live.mode === "readonly") {
      throw preflightError(tag, "readonly mode locked");
    }
    if (initHasLivePreflightField) {
      if ((live.preflightEdits ?? "off") !== expectedMode) {
        throw preflightError(tag, "preflightEdits policy changed");
      }
    } else if (live.preflightEdits !== undefined && live.preflightEdits !== expectedMode) {
      throw preflightError(tag, "preflightEdits policy changed");
    }
    if (initSyntaxCfgSig !== null && live.windowsSyntaxCheck !== undefined && readSyntaxConfigSig(live.windowsSyntaxCheck) !== initSyntaxCfgSig) {
      throw preflightError(tag, "windowsSyntaxCheck policy changed");
    }
    const curRootsSig = JSON.stringify(getEnabledRoots(live.workspaces || []));
    if (curRootsSig !== initialRootsSig) {
      throw preflightError(tag, "workspace policy changed");
    }
    const curCeiling = Array.isArray(live.localWorkspaces) ? live.localWorkspaces : (live.workspaces || []);
    if (JSON.stringify(getEnabledRoots(curCeiling)) !== initialCeilingSig) {
      throw preflightError(tag, "workspace ceiling changed");
    }
  }
  return live;
}

function validateJsonBuffer(buf, tag) {
  if (!Buffer.isBuffer(buf)) {
    throw preflightError(tag, "invalid candidate buffer");
  }
  if (buf.length > MAX_JSON_PREFLIGHT_BYTES) {
    throw preflightError(tag, "JSON exceeds 2 MiB limit");
  }
  let text;
  try {
    text = UTF8_STRICT_DECODER.decode(buf);
  } catch {
    throw preflightError(tag, "invalid UTF-8 in JSON");
  }
  if (text.length > 0 && text.charCodeAt(0) === 0xfeff) {
    text = text.slice(1);
  }
  try {
    JSON.parse(text);
  } catch {
    throw preflightError(tag, "invalid JSON syntax");
  }
}

async function getJsCheckerFn() {
  if (_testJsChecker) return _testJsChecker;
  const mod = await import("./windows-syntax.mjs");
  if (typeof mod?.checkWindowsSyntaxCandidate !== "function") {
    throw new Error("missing checkWindowsSyntaxCandidate");
  }
  return mod.checkWindowsSyntaxCandidate;
}

function assertCleanJsResult(res, signal, tag) {
  if (!res || typeof res !== "object") {
    throw preflightError(tag, "JS check returned invalid result");
  }
  if (res.cancelled === true || signal?.aborted) {
    throw preflightError(tag, "JS check cancelled");
  }
  if (res.timedOut === true) {
    throw preflightError(tag, "JS check timed out");
  }
  if (res.maxBufferExceeded === true) {
    throw preflightError(tag, "JS check output limit exceeded");
  }
  if (res.spawnError !== null && res.spawnError !== undefined) {
    throw preflightError(tag, "JS checker unavailable or rejected");
  }
  const hasCleanFlags =
    res.timedOut === false &&
    res.cancelled === false &&
    res.maxBufferExceeded === false &&
    res.spawnError === null;
  if (hasCleanFlags && res.exitCode === 0 && res.stdout === "" && res.stderr === "") {
    return;
  }
  if (hasCleanFlags && res.exitCode === 1 && res.stdout === "" && typeof res.stderr === "string") {
    const m = res.stderr.match(SYNTAX_LINE_RE);
    const lineSuffix = m ? ` (line ${m[1]})` : "";
    throw preflightError(tag, `invalid JS syntax${lineSuffix}`);
  }
  throw preflightError(tag, "JS check failed");
}

export async function runEditPreflight(
  candidates,
  {
    preflightEdits,
    windowsSyntaxCheck = null,
    workspaces = [],
    ceilingWorkspaces = null,
    signal = null,
    getLiveState = null,
  } = {}
) {
  const mode = validatePreflightMode(preflightEdits);
  if (mode === "off") return;
  if (!Array.isArray(candidates) || candidates.length === 0) return;

  const deadlineMonoMs = performance.now() + BATCH_PREFLIGHT_BUDGET_MS;
  const initLive = typeof getLiveState === "function" ? getLiveState() : null;
  const initWorkspaces = Array.isArray(initLive?.workspaces) ? initLive.workspaces : workspaces;
  const initCeiling = Array.isArray(initLive?.localWorkspaces)
    ? initLive.localWorkspaces
    : Array.isArray(ceilingWorkspaces)
      ? ceilingWorkspaces
      : initWorkspaces;
  const initialRootsSig = JSON.stringify(getEnabledRoots(initWorkspaces));
  const initialCeilingSig = JSON.stringify(getEnabledRoots(initCeiling));
  const initHasLivePreflightField = Boolean(initLive && initLive.preflightEdits !== undefined);
  const initSyntaxCfgSig =
    mode === "json-js" && initLive && initLive.windowsSyntaxCheck !== undefined
      ? readSyntaxConfigSig(initLive.windowsSyntaxCheck)
      : null;

  const checkGuard = (tag) =>
    assertBudgetAndPolicy(
      tag,
      mode,
      deadlineMonoMs,
      signal,
      getLiveState,
      initialRootsSig,
      initialCeilingSig,
      initHasLivePreflightField,
      initSyntaxCfgSig
    );

  checkGuard("candidate #1");

  const classified = candidates.map((item, idx) => {
    const tag = `candidate #${idx + 1}`;
    const ext = classifyCandidateExt(item?.rawPath, item?.filePath, tag);
    return {
      idx,
      tag,
      ext,
      filePath: item.filePath,
      candidateBuffer: item.candidateBuffer,
      isPackageJson: ext === ".json" && path.basename(item.filePath).toLowerCase() === "package.json",
    };
  });

  if (mode === "json-js") {
    const hasPackageJson = classified.some((c) => c.isPackageJson);
    const dotJsEntry = classified.find((c) => c.ext === ".js");
    if (hasPackageJson && dotJsEntry) {
      throw preflightError(dotJsEntry.tag, "cannot check .js in same batch as package.json; split into separate edits");
    }
  }

  let jsChecker = null;
  for (const item of classified) {
    checkGuard(item.tag);

    if (item.ext === ".json") {
      validateJsonBuffer(item.candidateBuffer, item.tag);
      continue;
    }

    if (mode === "json-js" && JS_EXTS.has(item.ext)) {
      if (!Buffer.isBuffer(item.candidateBuffer)) {
        throw preflightError(item.tag, "invalid candidate buffer");
      }
      if (item.candidateBuffer.length > MAX_JS_PREFLIGHT_BYTES) {
        throw preflightError(item.tag, "JS exceeds 256 KiB limit");
      }
      if (!windowsSyntaxCheck || typeof windowsSyntaxCheck !== "object") {
        throw preflightError(item.tag, "windowsSyntaxCheck not configured");
      }
      if (!jsChecker) {
        try {
          jsChecker = await getJsCheckerFn();
        } catch {
          throw preflightError(item.tag, "JS checker unavailable");
        }
        checkGuard(item.tag);
      }

      const remainingMs = Math.floor(deadlineMonoMs - performance.now());
      if (remainingMs <= 0) {
        throw preflightError(item.tag, "timed out");
      }
      const curLive = checkGuard(item.tag);
      const activeWorkspaces = Array.isArray(curLive?.workspaces) ? curLive.workspaces : workspaces;
      const activeCeiling = Array.isArray(curLive?.localWorkspaces)
        ? curLive.localWorkspaces
        : Array.isArray(ceilingWorkspaces)
          ? ceilingWorkspaces
          : activeWorkspaces;

      let res;
      try {
        res = await jsChecker(item.filePath, item.candidateBuffer, {
          config: windowsSyntaxCheck,
          workspaces: activeWorkspaces,
          ceilingWorkspaces: activeCeiling,
          timeoutMs: remainingMs,
          signal,
        });
      } catch {
        if (signal?.aborted) throw preflightError(item.tag, "JS check cancelled");
        throw preflightError(item.tag, "JS checker failed");
      }
      checkGuard(item.tag);
      assertCleanJsResult(res, signal, item.tag);
    }
  }

  checkGuard(`candidate #${classified.length}`);
}
