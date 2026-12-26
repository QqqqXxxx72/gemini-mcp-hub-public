// Read-only static code diagnostics tool (tsc / eslint / ruff).
// Executes local project checkers with shell: false, sanitized env, shared deadline,
// process-tree termination on timeout/cancel, sensitive-path filtering, and output redaction.

import { spawn } from "node:child_process";
import fsSync from "node:fs";
import fs from "node:fs/promises";
import path from "node:path";
import { redactSensitiveText } from "../shared/sensitive.mjs";
import { clampDiagnosticsTimeoutSec } from "../shared/timeouts.mjs";
import { buildSafeChildEnv, killProcessTree } from "./proc-util.mjs";
import { getEffectiveRealRoots, IGNORE_DIRS, isReadOnlyWorkspacePath, isRealPathInsideRoots, isSensitivePath, resolveSafePath } from "./sandbox.mjs";

const MAX_DIAGNOSTICS = 200;
const MAX_CHECKER_OUTPUT_BYTES = 8 * 1024 * 1024;
const MAX_MESSAGE_CHARS = 500;
const MAX_DETAIL_CHARS = 400;
const MAX_NODE_CHECK_FILES = 200;
const NODE_CHECK_CONCURRENCY = 4;
const JS_EXT_RE = /\.(?:js|mjs|cjs)$/i;

export function parseNodeCheckError(stderr, filePath, projectPath = "") {
  const text = String(stderr || "").trim();
  if (!/^\s*SyntaxError\s*:/im.test(text)) {
    return null;
  }
  const relFile = projectPath ? normalizeDiagnosticFile(filePath, projectPath) : String(filePath || "").replace(/\\/g, "/");
  const lines = text.split(/\r?\n/);
  let lineNum = 1;
  let message = "";
  for (const l of lines) {
    const m = l.match(/:(\d+)(?::\d+)?\s*$/);
    if (m && lineNum === 1) lineNum = Math.max(1, Number(m[1]) || 1);
    if (/^\s*SyntaxError\s*:/i.test(l)) {
      message = l.trim().replace(/^SyntaxError\s*:\s*/i, "");
      break;
    }
  }
  if (!message) {
    message = "SyntaxError";
  }
  return {
    file: relFile,
    line: lineNum,
    column: 1,
    severity: "error",
    code: "SyntaxError",
    message: redactSensitiveText(message).slice(0, MAX_MESSAGE_CHARS),
    source: "node-check",
  };
}

async function collectJsFilesForCheck(projectPath, realRoots, maxFiles = MAX_NODE_CHECK_FILES) {
  const found = [];
  let fileLimitReached = false;
  let unreadableDirs = 0;
  let rootUnreadable = false;
  const readdirFn = _testReaddir || ((dirPath) => fs.readdir(dirPath, { withFileTypes: true }));
  const visited = new Set();
  const queue = [projectPath];
  while (queue.length > 0 && !fileLimitReached) {
    const dir = queue.shift();
    if (visited.has(dir)) continue;
    visited.add(dir);
    let entries;
    try {
      entries = await readdirFn(dir);
    } catch {
      unreadableDirs++;
      if (dir === projectPath) rootUnreadable = true;
      continue;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const e of entries) {
      const full = path.join(dir, e.name);
      if (e.isDirectory() && !e.isSymbolicLink()) {
        if (!IGNORE_DIRS.has(e.name) && !isSensitivePath(full)) queue.push(full);
        continue;
      }
      if (!JS_EXT_RE.test(e.name) || isSensitivePath(full)) continue;
      const real = e.isSymbolicLink() ? await fs.realpath(full).catch(() => null) : full;
      if (!real || isSensitivePath(real) || !isRealPathInsideRoots(real, realRoots)) continue;
      if (e.isFile() || (e.isSymbolicLink() && (await fs.stat(real).catch(() => null))?.isFile())) {
        if (found.length >= maxFiles) {
          fileLimitReached = true;
          break;
        }
        found.push(full);
      }
    }
  }
  return { files: found, fileLimitReached, maxFiles, unreadableDirs, rootUnreadable };
}

let _testRunner = null;
let _testReaddir = null;

export function setDiagnosticsRunnerForTest(fn) {
  _testRunner = typeof fn === "function" ? fn : null;
}

export function setDiagnosticsReaddirForTest(fn) {
  _testReaddir = typeof fn === "function" ? fn : null;
}

function normalizeDiagnosticFile(rawFile, projectPath) {
  const s = String(rawFile || "").trim();
  if (!s) return "";
  const resolved = path.isAbsolute(s) ? path.resolve(s) : path.resolve(projectPath, s);
  const rel = path.relative(projectPath, resolved);
  if (!rel || (!rel.startsWith("..") && !path.isAbsolute(rel))) {
    return (rel || path.basename(resolved)).replace(/\\/g, "/");
  }
  return s.replace(/\\/g, "/");
}

function isDiagnosticSensitive(rawFile, projectPath) {
  const s = String(rawFile || "").trim();
  if (!s) return false;
  const resolved = path.isAbsolute(s) ? path.resolve(s) : path.resolve(projectPath, s);
  return isSensitivePath(s) || isSensitivePath(resolved);
}

export function parseTscOutput(stdout, projectPath = "", stats = null) {
  const findings = [];
  const fileRx = /^(.+?)\((\d+),(\d+)\):\s+(error|warning)\s+([^:\s]+):\s+(.*)$/;
  const globalRx = /^(error|warning)\s+(TS\d+)\s*:\s*(.*)$/i;
  for (const line of String(stdout || "").split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const m = trimmed.match(fileRx);
    if (m) {
      const rawFile = m[1].trim();
      if (projectPath && isDiagnosticSensitive(rawFile, projectPath)) {
        if (stats) stats.filteredSensitive = (stats.filteredSensitive || 0) + 1;
        continue;
      }
      findings.push({
        file: projectPath ? normalizeDiagnosticFile(rawFile, projectPath) : rawFile.replace(/\\/g, "/"),
        line: Number(m[2]),
        column: Number(m[3]),
        severity: m[4].toLowerCase(),
        code: m[5],
        message: redactSensitiveText(m[6]).slice(0, MAX_MESSAGE_CHARS),
        source: "tsc",
      });
      continue;
    }
    const gm = trimmed.match(globalRx);
    if (gm) {
      findings.push({
        file: "",
        line: 0,
        column: 0,
        severity: gm[1].toLowerCase(),
        code: gm[2].toUpperCase(),
        message: redactSensitiveText(gm[3]).slice(0, MAX_MESSAGE_CHARS),
        source: "tsc",
      });
    }
  }
  return findings;
}

export function parseEslintOutput(stdout, projectPath = "", stats = null) {
  const trimmed = String(stdout || "").trim();
  if (!trimmed) return [];
  let parsed;
  try {
    parsed = JSON.parse(trimmed);
  } catch (err) {
    throw new Error(`ESLint JSON parse failed: ${err instanceof Error ? err.message : String(err)}`);
  }
  if (!Array.isArray(parsed)) {
    throw new Error("ESLint output is not a JSON array.");
  }
  const findings = [];
  for (const fileEntry of parsed) {
    if (!fileEntry || typeof fileEntry !== "object") continue;
    const rawFile = String(fileEntry.filePath || "");
    const messages = Array.isArray(fileEntry.messages) ? fileEntry.messages : [];
    if (projectPath && isDiagnosticSensitive(rawFile, projectPath)) {
      if (stats) stats.filteredSensitive = (stats.filteredSensitive || 0) + messages.length;
      continue;
    }
    const fileLabel = projectPath ? normalizeDiagnosticFile(rawFile, projectPath) : rawFile.replace(/\\/g, "/");
    for (const msg of messages) {
      if (!msg || typeof msg !== "object") continue;
      findings.push({
        file: fileLabel,
        line: Number(msg.line || 1),
        column: Number(msg.column || 1),
        severity: Number(msg.severity) === 2 ? "error" : "warning",
        code: String(msg.ruleId ?? ""),
        message: redactSensitiveText(msg.message ?? "").slice(0, MAX_MESSAGE_CHARS),
        source: "eslint",
      });
    }
  }
  return findings;
}

export function parseRuffOutput(stdout, projectPath = "", stats = null) {
  const trimmed = String(stdout || "").trim();
  if (!trimmed) return [];
  let parsed;
  try {
    parsed = JSON.parse(trimmed);
  } catch (err) {
    throw new Error(`Ruff JSON parse failed: ${err instanceof Error ? err.message : String(err)}`);
  }
  if (!Array.isArray(parsed)) {
    throw new Error("Ruff output is not a JSON array.");
  }
  const findings = [];
  for (const item of parsed) {
    if (!item || typeof item !== "object") continue;
    const rawFile = String(item.filename || "");
    if (projectPath && isDiagnosticSensitive(rawFile, projectPath)) {
      if (stats) stats.filteredSensitive = (stats.filteredSensitive || 0) + 1;
      continue;
    }
    const code = String(item.code ?? "");
    findings.push({
      file: projectPath ? normalizeDiagnosticFile(rawFile, projectPath) : rawFile.replace(/\\/g, "/"),
      line: Number(item.location?.row ?? item.row ?? 1),
      column: Number(item.location?.column ?? item.column ?? 1),
      severity: /^[EF]/i.test(code) ? "error" : "warning",
      code,
      message: redactSensitiveText(item.message ?? "").slice(0, MAX_MESSAGE_CHARS),
      source: "ruff",
    });
  }
  return findings;
}

function findNodeBin(projectPath, relSegments, realRoots) {
  let dir = path.resolve(projectPath);
  while (isRealPathInsideRoots(dir, realRoots)) {
    const candidate = path.join(dir, "node_modules", ...relSegments);
    try {
      if (fsSync.statSync(candidate).isFile()) {
        return candidate;
      }
    } catch {}
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return null;
}

function execChecker(bin, argv, cwd, timeoutMs, signal = null) {
  if (_testRunner) {
    return _testRunner({ bin, argv, cwd, timeoutMs, signal });
  }
  if (signal?.aborted) {
    return Promise.resolve({
      exitCode: -1,
      timedOut: false,
      cancelled: true,
      maxBufferExceeded: false,
      stdout: "",
      stderr: "",
      spawnError: null,
    });
  }
  return new Promise((resolve) => {
    let settled = false;
    let timedOut = false;
    let cancelled = false;
    let maxBufferExceeded = false;
    let outBytes = 0;
    let errBytes = 0;
    const outChunks = [];
    const errChunks = [];
    let timer = null;

    let child;
    try {
      child = spawn(bin, argv, {
        cwd,
        shell: false,
        windowsHide: true,
        detached: process.platform !== "win32",
        stdio: ["ignore", "pipe", "pipe"],
        env: buildSafeChildEnv(),
      });
    } catch (err) {
      resolve({
        exitCode: -1,
        timedOut: false,
        cancelled: false,
        maxBufferExceeded: false,
        stdout: "",
        stderr: "",
        spawnError: err,
      });
      return;
    }

    const cleanup = () => {
      if (timer) {
        clearTimeout(timer);
        timer = null;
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

    const onAbort = () => {
      cancelled = true;
      killProcessTree(child);
    };

    if (signal) {
      signal.addEventListener("abort", onAbort, { once: true });
    }

    timer = setTimeout(() => {
      timedOut = true;
      killProcessTree(child);
    }, Math.max(200, timeoutMs));
    timer.unref?.();

    child.stdout?.on("data", (chunk) => {
      if (outBytes >= MAX_CHECKER_OUTPUT_BYTES) {
        maxBufferExceeded = true;
        killProcessTree(child);
        return;
      }
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      const remain = MAX_CHECKER_OUTPUT_BYTES - outBytes;
      if (buf.length > remain) {
        outChunks.push(buf.subarray(0, remain));
        outBytes = MAX_CHECKER_OUTPUT_BYTES;
        maxBufferExceeded = true;
        killProcessTree(child);
      } else {
        outChunks.push(buf);
        outBytes += buf.length;
      }
    });

    child.stderr?.on("data", (chunk) => {
      if (errBytes >= MAX_CHECKER_OUTPUT_BYTES) return;
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      const remain = MAX_CHECKER_OUTPUT_BYTES - errBytes;
      if (buf.length > remain) {
        errChunks.push(buf.subarray(0, remain));
        errBytes = MAX_CHECKER_OUTPUT_BYTES;
      } else {
        errChunks.push(buf);
        errBytes += buf.length;
      }
    });

    child.on("error", (err) => {
      finish({
        exitCode: -1,
        timedOut,
        cancelled,
        maxBufferExceeded,
        stdout: Buffer.concat(outChunks).toString("utf-8"),
        stderr: Buffer.concat(errChunks).toString("utf-8"),
        spawnError: err,
      });
    });

    child.on("close", (code) => {
      finish({
        exitCode: typeof code === "number" ? code : -1,
        timedOut,
        cancelled,
        maxBufferExceeded,
        stdout: Buffer.concat(outChunks).toString("utf-8"),
        stderr: Buffer.concat(errChunks).toString("utf-8"),
        spawnError: null,
      });
    });
  });
}

function resolveTimeoutSec(args) {
  if (args.timeout_sec !== undefined && args.timeout_sec !== null && args.timeout_sec !== "") {
    return clampDiagnosticsTimeoutSec(args.timeout_sec);
  }
  if (args.timeoutMs !== undefined && args.timeoutMs !== null && args.timeoutMs !== "") {
    const ms = Number(args.timeoutMs);
    if (Number.isFinite(ms) && ms > 0) {
      return clampDiagnosticsTimeoutSec(Math.round(ms / 1000));
    }
  }
  return clampDiagnosticsTimeoutSec(undefined);
}

function expandSensitiveLiterals(sensitiveLiterals) {
  if (!sensitiveLiterals) return [];
  const out = new Set();
  for (const val of sensitiveLiterals) {
    if (!val || typeof val !== "string") continue;
    out.add(val);
    out.add(val.replace(/\\/g, "\\\\"));
    out.add(val.replace(/\\/g, "/"));
  }
  return [...out];
}

function redactDiagnosticDetail(raw, sensitiveLiterals = null) {
  let text = redactSensitiveText(String(raw ?? ""));
  for (const val of expandSensitiveLiterals(sensitiveLiterals)) {
    text = text.split(val).join("[redacted]");
  }
  return text.slice(0, MAX_DETAIL_CHARS);
}

function scrubWindowsSyntaxText(raw, sensitiveLiterals = null) {
  let text = String(raw ?? "");
  for (const val of expandSensitiveLiterals(sensitiveLiterals)) {
    text = text.split(val).join("[redacted]");
  }
  return redactSensitiveText(text);
}

function summarizeOverallStatus(checks, totalFindings, totalHiddenFindings = 0) {
  const statuses = checks.map((c) => c.status);
  const hasFailed = statuses.includes("failed");
  const hasPartial = statuses.includes("partial");
  const hasCompleted = checks.some((c) => c.ran);
  if (hasPartial || (hasCompleted && hasFailed)) return "partial";
  if (!hasCompleted && hasFailed) return "failed";
  if (!hasCompleted) return "skipped";
  if (totalFindings > 0) return "findings";
  if (totalHiddenFindings > 0) return "findings_hidden";
  return "passed";
}

export async function runCodeDiagnostics(args = {}, workspaces = [], opts = {}) {
  const signal = opts.signal || null;
  if (signal?.aborted) {
    return { ok: false, text: "Error: code_diagnostics cancelled", meta: { status: "cancelled" } };
  }

  const ceilingWorkspaces = Array.isArray(opts.ceilingWorkspaces) ? opts.ceilingWorkspaces : null;
  const resolvedTarget = await resolveSafePath(args.path ?? ".", workspaces, ceilingWorkspaces ? { ceilingWorkspaces } : {});
  const realRoots = await getEffectiveRealRoots(workspaces, ceilingWorkspaces);
  const st = await fs.stat(resolvedTarget);
  const projectPath = st.isFile() ? path.dirname(resolvedTarget) : resolvedTarget;
  const timeoutSec = resolveTimeoutSec(args);
  const deadline = Date.now() + timeoutSec * 1000;

  // P1-01 + S1 + S4: Never run project-supplied checkers/plugins/config scripts in gateway readonly mode,
  // readOnly workspaces, when local host commands are disabled, without explicit local allowProjectDiagnostics=true,
  // or when local windowsSyntaxCheck is enabled.
  const windowsSyntaxRequested = opts.windowsSyntaxCheck !== undefined && opts.windowsSyntaxCheck !== null;
  let windowsSyntaxConfig = null;
  let windowsSyntaxChecker = null;
  const sensitiveLiterals = [];
  if (windowsSyntaxRequested) {
    if (opts.windowsSyntaxCheck && typeof opts.windowsSyntaxCheck === "object") {
      if (typeof opts.windowsSyntaxCheck.helperPath === "string" && opts.windowsSyntaxCheck.helperPath) {
        sensitiveLiterals.push(opts.windowsSyntaxCheck.helperPath);
      }
      if (typeof opts.windowsSyntaxCheck.sha256 === "string" && opts.windowsSyntaxCheck.sha256) {
        sensitiveLiterals.push(opts.windowsSyntaxCheck.sha256);
      }
    }
    try {
      const wsxMod = await import("./windows-syntax.mjs");
      windowsSyntaxConfig = wsxMod.parseWindowsSyntaxCheck(opts.windowsSyntaxCheck);
      if (!windowsSyntaxConfig || typeof wsxMod.checkWindowsSyntax !== "function") {
        throw new Error("windows-syntax module did not provide a valid checker configuration");
      }
      sensitiveLiterals.push(windowsSyntaxConfig.helperPath, windowsSyntaxConfig.sha256);
      windowsSyntaxChecker = wsxMod.checkWindowsSyntax;
    } catch (err) {
      const detail = redactDiagnosticDetail(
        `Windows isolated JS syntax check unavailable or invalid: ${err?.message || err}`,
        sensitiveLiterals
      );
      const checksOnFail = [
        { name: "tsc", ran: false, status: "blocked", detail: "Blocked by windowsSyntaxCheck: refusing to execute project-supplied checker/config code." },
        { name: "eslint", ran: false, status: "blocked", detail: "Blocked by windowsSyntaxCheck: refusing to execute project-supplied checker/config code." },
        { name: "ruff", ran: false, status: "blocked", detail: "Blocked by windowsSyntaxCheck: refusing to execute project-supplied checker/config code." },
        { name: "node-check", ran: false, status: "failed", isolated: true, executionMode: "windows-isolated", detail },
      ];
      return {
        ok: false,
        text: scrubWindowsSyntaxText(`Error: ${detail}`, sensitiveLiterals),
        meta: {
          status: "failed",
          restricted: true,
          restrictionReason: "windows isolated JS syntax check enabled",
          windowsSyntaxCheck: true,
          executionMode: "windows-isolated",
          totalFindings: 0,
          hiddenFindings: 0,
          checksExecuted: 0,
          unreadableDirs: 0,
          truncated: false,
          diagnosticsTruncated: false,
          fileLimitReached: false,
          coverageComplete: false,
          checks: checksOnFail,
        },
      };
    }
  }
  const redactDetail = (raw) => redactDiagnosticDetail(raw, sensitiveLiterals.length ? sensitiveLiterals : null);
  const windowsSyntaxEnabled = Boolean(windowsSyntaxRequested && windowsSyntaxConfig && windowsSyntaxChecker);

  const gatewayReadonly = opts.gatewayMode === "readonly" || args?.__readonlyMode === true;
  const disableHostCommands = opts.disableHostCommands === true;
  const allowProjectDiagnostics = !windowsSyntaxEnabled && opts.allowProjectDiagnostics === true;
  const roOpts = ceilingWorkspaces ? { ceilingWorkspaces } : {};
  const workspaceReadOnly =
    (await isReadOnlyWorkspacePath(resolvedTarget, workspaces, roOpts)) ||
    (await isReadOnlyWorkspacePath(projectPath, workspaces, roOpts));
  const restricted =
    windowsSyntaxEnabled || gatewayReadonly || workspaceReadOnly || disableHostCommands || !allowProjectDiagnostics;
  const restrictionReasons = [];
  if (windowsSyntaxEnabled) restrictionReasons.push("windows isolated JS syntax check enabled");
  if (gatewayReadonly) restrictionReasons.push("gateway readonly mode");
  if (workspaceReadOnly) restrictionReasons.push("readOnly workspace");
  if (disableHostCommands) restrictionReasons.push("local host commands disabled (disableHostCommands=true)");
  if (!windowsSyntaxEnabled && !allowProjectDiagnostics) {
    restrictionReasons.push("project diagnostics require explicit local authorization (allowProjectDiagnostics=true)");
  }
  const restrictionReason = restrictionReasons.join(" and ");

  const checks = [];
  const diagnostics = [];
  let totalFindings = 0;
  let totalHiddenFindings = 0;
  let nodeFileLimitReached = false;
  let nodeUnreadableDirs = 0;

  const pushCheck = (entry) => {
    checks.push({
      ...entry,
      detail: redactDetail(entry.detail),
    });
  };

  const runChecker = async (name, bin, argv, parser) => {
    if (signal?.aborted) return false;
    const remainingMs = deadline - Date.now();
    if (remainingMs <= 0) {
      pushCheck({
        name,
        ran: false,
        status: "failed",
        detail: `Skipped: total timeout budget (${timeoutSec}s) exhausted.`,
      });
      return true;
    }
    const res = await execChecker(bin, argv, projectPath, remainingMs, signal);
    if (res.cancelled || signal?.aborted) {
      return false;
    }
    if (res.spawnError) {
      return { spawnError: res.spawnError };
    }
    if (res.timedOut) {
      pushCheck({
        name,
        ran: false,
        status: "failed",
        detail: `Timed out after ${Math.round(remainingMs)}ms.`,
      });
      return true;
    }
    if (res.maxBufferExceeded) {
      pushCheck({
        name,
        ran: false,
        status: "failed",
        detail: "Output exceeded max buffer (8 MiB).",
      });
      return true;
    }
    const stats = { filteredSensitive: 0 };
    let parsed;
    try {
      parsed = parser(res.stdout, projectPath, stats);
      if (name === "tsc" && parsed.length === 0 && String(res.stderr || "").trim()) {
        parsed = parser(res.stderr, projectPath, stats);
      }
    } catch (err) {
      pushCheck({
        name,
        ran: false,
        status: "failed",
        detail: String(err instanceof Error ? err.message : err),
      });
      return true;
    }
    if (res.exitCode !== 0 && parsed.length === 0 && stats.filteredSensitive === 0) {
      const sample = String(res.stderr || res.stdout || "").trim();
      const reason = sample ? `exit code ${res.exitCode} (unparseable output): ${sample}` : `exit code ${res.exitCode} (no parseable diagnostics)`;
      pushCheck({
        name,
        ran: false,
        status: "failed",
        detail: reason,
      });
      return true;
    }
    totalFindings += parsed.length;
    totalHiddenFindings += stats.filteredSensitive || 0;
    const checkStatus =
      parsed.length > 0 ? "findings" : stats.filteredSensitive > 0 ? "findings_hidden" : "passed";
    const detail =
      parsed.length === 0 && stats.filteredSensitive > 0
        ? `0 visible finding(s), ${stats.filteredSensitive} hidden finding(s) filtered by sensitive-path policy, exit code ${res.exitCode}`
        : `${parsed.length} finding(s), exit code ${res.exitCode}${stats.filteredSensitive > 0 ? `, ${stats.filteredSensitive} hidden finding(s) filtered` : ""}`;
    pushCheck({
      name,
      ran: true,
      status: checkStatus,
      ...(stats.filteredSensitive > 0 ? { hiddenFindings: stats.filteredSensitive } : {}),
      detail,
    });
    for (const item of parsed) {
      if (diagnostics.length >= MAX_DIAGNOSTICS) break;
      diagnostics.push(item);
    }
    return true;
  };

  const hasProjectCheckerCandidate =
    Boolean(findNodeBin(projectPath, ["typescript", "bin", "tsc"], realRoots)) ||
    Boolean(findNodeBin(projectPath, ["eslint", "bin", "eslint.js"], realRoots)) ||
    fsSync.existsSync(path.join(projectPath, "tsconfig.json")) ||
    fsSync.existsSync(path.join(projectPath, "jsconfig.json")) ||
    fsSync.existsSync(path.join(projectPath, "ruff.toml")) ||
    fsSync.existsSync(path.join(projectPath, ".ruff.toml")) ||
    fsSync.existsSync(path.join(projectPath, "pyproject.toml"));
  const readonlyRestricted = gatewayReadonly || workspaceReadOnly;

  if (restricted) {
    if (windowsSyntaxEnabled || readonlyRestricted || hasProjectCheckerCandidate) {
      const blockedMsg = `Blocked in ${restrictionReason}: refusing to execute project-supplied checker/config code.`;
      pushCheck({ name: "tsc", ran: false, status: "blocked", detail: blockedMsg });
      pushCheck({ name: "eslint", ran: false, status: "blocked", detail: blockedMsg });
      pushCheck({ name: "ruff", ran: false, status: "blocked", detail: blockedMsg });
    } else {
      pushCheck({ name: "tsc", ran: false, status: "skipped", detail: "TypeScript not installed in this project." });
      pushCheck({ name: "eslint", ran: false, status: "skipped", detail: "ESLint not installed in this project." });
      pushCheck({ name: "ruff", ran: false, status: "skipped", detail: "No ruff.toml, .ruff.toml, or pyproject.toml found." });
    }
  } else {
    // 1. TypeScript (tsc)
    const rawTscBin = findNodeBin(projectPath, ["typescript", "bin", "tsc"], realRoots);
    const tscBin = rawTscBin && !(await isReadOnlyWorkspacePath(rawTscBin, workspaces, roOpts)) ? rawTscBin : null;
    const hasTsConfig =
      fsSync.existsSync(path.join(projectPath, "tsconfig.json")) ||
      fsSync.existsSync(path.join(projectPath, "jsconfig.json"));
    if (tscBin && hasTsConfig) {
      const r = await runChecker("tsc", process.execPath, [tscBin, "--noEmit", "--pretty", "false"], parseTscOutput);
      if (r === false) return { ok: false, text: "Error: code_diagnostics cancelled", meta: { status: "cancelled" } };
      if (r && r.spawnError) {
        pushCheck({ name: "tsc", ran: false, status: "failed", detail: String(r.spawnError.message || r.spawnError) });
      }
    } else if (rawTscBin && !tscBin) {
      pushCheck({ name: "tsc", ran: false, status: "blocked", detail: "Blocked: TypeScript binary resides in a readOnly workspace." });
    } else if (tscBin) {
      pushCheck({ name: "tsc", ran: false, status: "skipped", detail: "No tsconfig.json/jsconfig.json found." });
    } else {
      pushCheck({ name: "tsc", ran: false, status: "skipped", detail: "TypeScript not installed in this project." });
    }

    // 2. ESLint
    const rawEslintBin = findNodeBin(projectPath, ["eslint", "bin", "eslint.js"], realRoots);
    const eslintBin = rawEslintBin && !(await isReadOnlyWorkspacePath(rawEslintBin, workspaces, roOpts)) ? rawEslintBin : null;
    if (eslintBin) {
      const r = await runChecker("eslint", process.execPath, [eslintBin, "-f", "json", "."], parseEslintOutput);
      if (r === false) return { ok: false, text: "Error: code_diagnostics cancelled", meta: { status: "cancelled" } };
      if (r && r.spawnError) {
        pushCheck({ name: "eslint", ran: false, status: "failed", detail: String(r.spawnError.message || r.spawnError) });
      }
    } else if (rawEslintBin && !eslintBin) {
      pushCheck({ name: "eslint", ran: false, status: "blocked", detail: "Blocked: ESLint binary resides in a readOnly workspace." });
    } else {
      pushCheck({ name: "eslint", ran: false, status: "skipped", detail: "ESLint not installed in this project." });
    }

    // 3. Ruff (Python)
    const hasRuffConfig =
      fsSync.existsSync(path.join(projectPath, "ruff.toml")) ||
      fsSync.existsSync(path.join(projectPath, ".ruff.toml")) ||
      fsSync.existsSync(path.join(projectPath, "pyproject.toml"));
    if (hasRuffConfig) {
      let r = await runChecker("ruff", "ruff", ["check", "--output-format", "json", "."], parseRuffOutput);
      if (r === false) return { ok: false, text: "Error: code_diagnostics cancelled", meta: { status: "cancelled" } };
      if (r && r.spawnError && r.spawnError.code === "ENOENT") {
        const pyBin = process.platform === "win32" ? "python" : "python3";
        r = await runChecker("ruff", pyBin, ["-m", "ruff", "check", "--output-format", "json", "."], parseRuffOutput);
        if (r === false) return { ok: false, text: "Error: code_diagnostics cancelled", meta: { status: "cancelled" } };
        if (r && r.spawnError) {
          pushCheck({ name: "ruff", ran: false, status: "skipped", detail: "ruff not installed." });
        }
      } else if (r && r.spawnError) {
        pushCheck({ name: "ruff", ran: false, status: "failed", detail: String(r.spawnError.message || r.spawnError) });
      }
    } else {
      pushCheck({ name: "ruff", ran: false, status: "skipped", detail: "No ruff.toml, .ruff.toml, or pyproject.toml found." });
    }
  }

  if (signal?.aborted) {
    return { ok: false, text: "Error: code_diagnostics cancelled", meta: { status: "cancelled" } };
  }

  // 4. Pure JS/ESM static syntax check (node --check) when restricted or when neither tsc nor eslint ran
  const tscRan = checks.some((c) => c.name === "tsc" && c.ran);
  const eslintRan = checks.some((c) => c.name === "eslint" && c.ran);
  if (restricted || (!tscRan && !eslintRan)) {
    const collected = st.isFile()
      ? {
          files: JS_EXT_RE.test(resolvedTarget) && !isSensitivePath(resolvedTarget) ? [resolvedTarget] : [],
          fileLimitReached: false,
          maxFiles: MAX_NODE_CHECK_FILES,
          unreadableDirs: 0,
          rootUnreadable: false,
        }
      : await collectJsFilesForCheck(projectPath, realRoots);
    const jsFiles = collected.files;
    nodeFileLimitReached = Boolean(collected.fileLimitReached);
    nodeUnreadableDirs = Number(collected.unreadableDirs || 0);
    if (jsFiles.length > 0) {
      let nextIdx = 0;
      let checkedCount = 0;
      let failedCount = 0;
      let timedOutFiles = 0;
      let lastFailureReason = "";
      let timedOutAny = false;
      const nodeFindings = [];
      const workers = Array.from({ length: Math.min(NODE_CHECK_CONCURRENCY, jsFiles.length) }, async () => {
        while (nextIdx < jsFiles.length) {
          if (signal?.aborted) return;
          const remainingMs = deadline - Date.now();
          if (remainingMs <= 0) {
            timedOutAny = true;
            return;
          }
          const fp = jsFiles[nextIdx++];
          let res;
          if (windowsSyntaxEnabled) {
            try {
              res = await windowsSyntaxChecker(fp, {
                config: windowsSyntaxConfig,
                workspaces,
                ceilingWorkspaces,
                timeoutMs: remainingMs,
                signal,
              });
            } catch (err) {
              res = {
                exitCode: -1,
                timedOut: false,
                cancelled: false,
                maxBufferExceeded: false,
                stdout: "",
                stderr: "",
                spawnError: err instanceof Error ? err : new Error(String(err)),
              };
            }
          } else {
            res = await execChecker(process.execPath, ["--check", fp], projectPath, remainingMs, signal);
          }
          if (res.cancelled || signal?.aborted) return;
          if (res.timedOut) {
            timedOutAny = true;
            timedOutFiles++;
            failedCount++;
            if (!lastFailureReason) {
              lastFailureReason = windowsSyntaxEnabled
                ? "isolated JS syntax check timed out"
                : "node --check timed out";
            }
            return;
          }
          if (windowsSyntaxEnabled && res.maxBufferExceeded) {
            failedCount++;
            if (!lastFailureReason) {
              lastFailureReason = redactDetail(
                res.spawnError?.message || "isolated JS syntax check exceeded protocol output limit"
              );
            }
            continue;
          }
          if (res.spawnError) {
            failedCount++;
            if (!lastFailureReason) {
              lastFailureReason = redactDetail(res.spawnError.message || res.spawnError);
            }
            continue;
          }
          if (res.maxBufferExceeded) {
            failedCount++;
            if (!lastFailureReason) lastFailureReason = "Output exceeded max buffer (8 MiB).";
            continue;
          }
          if (windowsSyntaxEnabled && res.exitCode === 0 && (String(res.stdout || "") !== "" || String(res.stderr || "") !== "")) {
            failedCount++;
            if (!lastFailureReason) {
              lastFailureReason = "isolated JS syntax check protocol violation (unexpected output on exit 0)";
            }
            continue;
          }
          if (res.exitCode !== 0) {
            const errText = String(res.stderr || res.stdout || "").trim();
            const parsedErr = errText ? parseNodeCheckError(errText, fp, projectPath) : null;
            if (!parsedErr) {
              failedCount++;
              if (!lastFailureReason) {
                const label = windowsSyntaxEnabled ? "isolated JS syntax check" : "node --check";
                lastFailureReason = errText
                  ? `${label} failed (exit ${res.exitCode}, non-syntax error): ${redactDetail(errText)}`
                  : `${label} exited with code ${res.exitCode} without output`;
              }
              continue;
            }
            checkedCount++;
            nodeFindings.push(parsedErr);
            continue;
          }
          checkedCount++;
        }
      });
      await Promise.all(workers);
      if (signal?.aborted) {
        return {
          ok: false,
          text: "Error: code_diagnostics cancelled",
          meta: {
            status: "cancelled",
            ...(windowsSyntaxEnabled ? { windowsSyntaxCheck: true, executionMode: "windows-isolated" } : {}),
          },
        };
      }
      totalFindings += nodeFindings.length;
      for (const item of nodeFindings) {
        if (diagnostics.length >= MAX_DIAGNOSTICS) break;
        diagnostics.push(item);
      }
      const selectedFiles = jsFiles.length;
      const unexecutedFiles = Math.max(0, selectedFiles - checkedCount - failedCount);
      const countLabel = nodeFileLimitReached
        ? `${checkedCount}/>=${selectedFiles + 1}`
        : `${checkedCount}/${selectedFiles}`;
      const isolatedMeta = windowsSyntaxEnabled
        ? { isolated: true, executionMode: "windows-isolated" }
        : {};
      if (checkedCount === 0) {
        const notes = [];
        if (timedOutFiles > 0) notes.push(`${timedOutFiles} timed out`);
        if (failedCount - timedOutFiles > 0) notes.push(`${failedCount - timedOutFiles} failed`);
        if (unexecutedFiles > 0) notes.push(`${unexecutedFiles} unexecuted`);
        if (nodeUnreadableDirs > 0) notes.push(`${nodeUnreadableDirs} unreadable directory(ies) skipped`);
        const label = windowsSyntaxEnabled ? "isolated JS syntax check" : "node --check";
        const reason = `Failed to complete ${label} (${notes.join(", ") || `${failedCount} failed`})${lastFailureReason ? `: ${lastFailureReason}` : ""}`;
        pushCheck({
          name: "node-check",
          ran: false,
          status: "failed",
          ...isolatedMeta,
          checkedFiles: 0,
          failedFiles: failedCount,
          timedOutFiles,
          unexecutedFiles,
          unreadableDirs: nodeUnreadableDirs,
          fileLimitReached: nodeFileLimitReached,
          fileLimit: collected.maxFiles,
          ...(nodeFileLimitReached ? { minTotalFiles: selectedFiles + 1 } : { totalFiles: selectedFiles }),
          detail: reason,
        });
      } else {
        const isPartial = nodeFileLimitReached || nodeUnreadableDirs > 0 || failedCount > 0 || timedOutAny || unexecutedFiles > 0;
        const status = isPartial ? "partial" : nodeFindings.length > 0 ? "findings" : "passed";
        const notes = [];
        if (failedCount > 0) notes.push(`${failedCount} failed`);
        if (timedOutFiles > 0) notes.push(`${timedOutFiles} timed out`);
        if (unexecutedFiles > 0) notes.push(`${unexecutedFiles} unexecuted`);
        if (nodeUnreadableDirs > 0) notes.push(`${nodeUnreadableDirs} unreadable directory(ies) skipped`);
        if (nodeFileLimitReached) notes.push(`file scan limit ${collected.maxFiles} reached (>=${selectedFiles + 1} JS/ESM files)`);
        const suffix = notes.length > 0 ? ` (partial: ${notes.join(", ")})` : "";
        const modeTag = windowsSyntaxEnabled ? " [windows-isolated]" : "";
        pushCheck({
          name: "node-check",
          ran: true,
          status,
          ...isolatedMeta,
          checkedFiles: checkedCount,
          failedFiles: failedCount,
          timedOutFiles,
          unexecutedFiles,
          unreadableDirs: nodeUnreadableDirs,
          fileLimitReached: nodeFileLimitReached,
          fileLimit: collected.maxFiles,
          ...(nodeFileLimitReached ? { minTotalFiles: selectedFiles + 1 } : { totalFiles: selectedFiles }),
          detail: `${nodeFindings.length} finding(s) across ${countLabel} JS/ESM file(s)${modeTag}${suffix}`,
        });
      }
    } else if (nodeUnreadableDirs > 0) {
      pushCheck({
        name: "node-check",
        ran: false,
        status: "failed",
        ...(windowsSyntaxEnabled ? { isolated: true, executionMode: "windows-isolated" } : {}),
        checkedFiles: 0,
        failedFiles: 0,
        timedOutFiles: 0,
        unexecutedFiles: 0,
        unreadableDirs: nodeUnreadableDirs,
        fileLimitReached: false,
        fileLimit: collected.maxFiles,
        detail: `Failed to scan ${nodeUnreadableDirs} directory(ies) for JS/ESM files; no files checked.`,
      });
    } else if (restricted && (windowsSyntaxEnabled || readonlyRestricted || hasProjectCheckerCandidate)) {
      const checkLabel = windowsSyntaxEnabled ? "isolated JS syntax check" : "trusted static node --check";
      const msg = `Error: [READ-ONLY LOCKED] code_diagnostics blocked project checkers (${restrictionReason}), and no JS/ESM files are available for ${checkLabel}.`;
      return {
        ok: false,
        text: scrubWindowsSyntaxText(msg, sensitiveLiterals),
        meta: {
          status: "blocked",
          restricted: true,
          restrictionReason,
          ...(windowsSyntaxEnabled ? { windowsSyntaxCheck: true, executionMode: "windows-isolated" } : {}),
          totalFindings: 0,
          hiddenFindings: 0,
          checksExecuted: 0,
          unreadableDirs: 0,
          fileLimitReached: false,
          coverageComplete: false,
          checks,
        },
      };
    } else {
      pushCheck({
        name: "node-check",
        ran: false,
        status: "skipped",
        checkedFiles: 0,
        unreadableDirs: 0,
        detail: "No JS/ESM files found.",
      });
    }
  }

  const overallStatus = summarizeOverallStatus(checks, totalFindings, totalHiddenFindings);
  const checksExecuted = checks.filter((c) => c.ran).length;
  const omittedCount = Math.max(0, totalFindings - diagnostics.length);
  const diagnosticsTruncated = totalFindings > MAX_DIAGNOSTICS;
  const coverageComplete =
    checksExecuted > 0 &&
    !nodeFileLimitReached &&
    nodeUnreadableDirs === 0 &&
    overallStatus !== "partial" &&
    overallStatus !== "failed" &&
    overallStatus !== "skipped" &&
    overallStatus !== "blocked";
  const payload = {
    path: projectPath,
    status: overallStatus,
    ...(restricted ? { restricted: true, restrictionReason } : {}),
    ...(windowsSyntaxEnabled ? { windowsSyntaxCheck: true, executionMode: "windows-isolated" } : {}),
    checks,
    diagnostics,
    totalFindings,
    hiddenFindings: totalHiddenFindings,
    checksExecuted,
    unreadableDirs: nodeUnreadableDirs,
    omittedCount,
    truncated: diagnosticsTruncated,
    diagnosticsTruncated,
    fileLimitReached: nodeFileLimitReached,
    coverageComplete,
  };
  const redactedChecks = JSON.parse(scrubWindowsSyntaxText(JSON.stringify(checks), sensitiveLiterals));
  return {
    ok: overallStatus !== "failed",
    text: scrubWindowsSyntaxText(JSON.stringify(payload, null, 2), sensitiveLiterals),
    meta: {
      status: overallStatus,
      ...(restricted ? { restricted: true, restrictionReason } : {}),
      ...(windowsSyntaxEnabled ? { windowsSyntaxCheck: true, executionMode: "windows-isolated" } : {}),
      totalFindings,
      hiddenFindings: totalHiddenFindings,
      checksExecuted,
      unreadableDirs: nodeUnreadableDirs,
      truncated: diagnosticsTruncated,
      diagnosticsTruncated,
      fileLimitReached: nodeFileLimitReached,
      coverageComplete,
      checks: redactedChecks,
    },
  };
}
