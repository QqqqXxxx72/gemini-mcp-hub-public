// Local MCP tools executed by the Node.js client inside enabled workspaces.

import { spawn } from "node:child_process";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { isMutatingFileToolCall, normalizeCheckpointAction } from "../shared/operation-policy.mjs";
import { assessCommandRisk, parseNativeReadCommand } from "../shared/risk.mjs";
import { isSensitiveGitArg, redactSensitiveText } from "../shared/sensitive.mjs";
import { sanitizeWorkspaces } from "../shared/workspace-policy.mjs";
import { listCheckpoints, restoreCheckpoint, restoreCheckpointsBatch } from "./checkpoints.mjs";
import {
  computeFileHandleSha256,
  executeDeleteFile,
  executeEditFile,
  executeEditFilesBatch,
  executeWriteFile,
  recoverPendingTransactions,
} from "./file-tx.mjs";
export { recoverPendingTransactions };
import { compactCommandOutput } from "./command-compact.mjs";
import { fsIndexManager } from "./fs-index.mjs";
export { compactCommandOutput };
import { resolvePreflightMode } from "./local-authority.mjs";
import { executeNativeReadCommand } from "./native-read-command.mjs";
import { buildSafeChildEnv, killProcessTree } from "./proc-util.mjs";
import { ShellExecutorPool } from "./shell-pool.mjs";
export { buildSafeChildEnv, killProcessTree };
import {
  IGNORE_DIRS,
  getEffectiveRealRoots,
  getEnabledRealRoots,
  getEnabledRoots,
  invalidateRealRootsCache,
  isReadOnlyWorkspacePath,
  isRealPathInsideRoots,
  isSensitivePath,
  resolveSafePath,
} from "./sandbox.mjs";

function getCeilingWorkspaces(state) {
  return Array.isArray(state?.localWorkspaces) ? state.localWorkspaces : null;
}

function hasOwn(obj, key) {
  return Boolean(obj && typeof obj === "object" && Object.prototype.hasOwnProperty.call(obj, key));
}

function getCurrentState(state) {
  const live = typeof state?.getLiveState === "function" ? state.getLiveState() : null;
  if (!live) return state || {};
  return {
    ...(state || {}),
    mode: live.mode ?? state?.mode,
    workspaces: live.workspaces ?? state?.workspaces,
    localWorkspaces: Array.isArray(live.localWorkspaces) ? live.localWorkspaces : state?.localWorkspaces,
    disableHostCommands: live.disableHostCommands !== undefined ? live.disableHostCommands : state?.disableHostCommands,
    allowProjectDiagnostics:
      live.allowProjectDiagnostics !== undefined ? live.allowProjectDiagnostics : state?.allowProjectDiagnostics,
    windowsSyntaxCheck:
      state?.windowsSyntaxCheck !== undefined
        ? state.windowsSyntaxCheck
        : live.windowsSyntaxCheck !== undefined
          ? live.windowsSyntaxCheck
          : null,
    preflightEdits:
      hasOwn(live, "preflightEdits") && live.preflightEdits !== undefined
        ? live.preflightEdits
        : hasOwn(state, "preflightEdits")
          ? state.preflightEdits
          : undefined,
    policyInvalidated: Boolean(live.policyInvalidated),
  };
}

export function onWorkspacesUpdated(workspaces) {
  invalidateRealRootsCache();
  getEnabledRealRoots(workspaces)
    .then((roots) => fsIndexManager.syncRoots(roots))
    .catch(() => {});
}

const MAX_STDOUT_BYTES = 32768;
const MAX_STDERR_BYTES = 16384;
const MAX_GREP_DEPTH = 15;
const MAX_GREP_FILES = 2000;
const GREP_TIME_BUDGET_MS = 15000;
const MAX_GREP_REQ_CACHE_ENTRIES = 64;
const MAX_GREP_REQ_CACHE_CHARS = 16384;
const EMPTY_GREP_MATCHES = Object.freeze([]);
const MAX_SLICE_OUTPUT_CHARS = 200_000;
const MAX_BATCH_READ_FILES = 10;
const MAX_BATCH_READ_TOTAL_CHARS = 240_000;
const MAX_BATCH_SEARCH_QUERIES = 8;
const MAX_BATCH_SEARCH_TOTAL_CHARS = 180_000;
const SEARCH_CONCURRENCY = 32;
const SEARCH_BATCH_SIZE = 64;
const READ_SHORT_CIRCUIT_CHUNK = 65536;
const MAX_HASH_BYTES = 8 * 1024 * 1024;
const MAX_OUTLINE_FILE_BYTES = 512 * 1024;
const GIT_DIFF_TIMEOUT_MS = 15000;
const BINARY_EXT_RE =
  /\.(?:png|jpe?g|gif|webp|ico|bmp|tiff?|avif|mp[34]|mov|avi|mkv|wav|flac|ogg|webm|woff2?|ttf|otf|eot|pdf|zip|gz|tgz|bz2|xz|7z|rar|exe|dll|so|dylib|bin|dat|db|sqlite3?|wasm|class|pyc|pyo|o|a|lib|obj|lockb)$/i;

function createRealpathCache() {
  const cache = new Map();
  return (targetPath) => {
    let p = cache.get(targetPath);
    if (!p) {
      p = fs.realpath(targetPath).catch(() => null);
      cache.set(targetPath, p);
    }
    return p;
  };
}

async function runBoundedPool(items, concurrency, workerFn) {
  if (!items.length) return [];
  const results = new Array(items.length);
  let nextIdx = 0;
  const workerCount = Math.min(Math.max(1, concurrency), items.length);
  const workers = Array.from({ length: workerCount }, async () => {
    while (true) {
      const idx = nextIdx++;
      if (idx >= items.length) break;
      results[idx] = await workerFn(items[idx], idx);
    }
  });
  await Promise.all(workers);
  return results;
}

let shellPool;

export function stopToolsSubsystem() {
  shellPool = undefined;
  fsIndexManager.stopAll();
}

async function runShell(command, cwd, timeoutSec, opts = {}) {
  const cmdStr = String(command || "");
  const shouldCompact = opts.compact !== false;
  const nativePlan = parseNativeReadCommand(cmdStr);
  if (nativePlan !== null) {
    return await executeNativeReadCommand(nativePlan, {
      command: cmdStr,
      cwd,
      timeoutSec,
      workspaces: opts.workspaces,
      ceilingWorkspaces: opts.ceilingWorkspaces,
      getLiveState: opts.getLiveState,
      disableHostCommands: Boolean(opts.disableHostCommands),
      mode: opts.mode,
      signal: opts.signal,
      compact: shouldCompact,
      compactFn: (text) => compactCommandOutput(text, { command: cmdStr }),
    });
  }
  shellPool ??= new ShellExecutorPool({ buildEnv: buildSafeChildEnv, killTree: killProcessTree });
  const res = await shellPool.run(cmdStr, cwd, timeoutSec, {
    signal: opts.signal,
  });
  const stdout = redactSensitiveText(res.stdout || "");
  const stderr = redactSensitiveText(res.stderr || "");
  if (res.timedOut) {
    const body = `${stdout}${stderr ? "\n[stderr]\n" + stderr : ""}`.trim();
    return {
      ok: false,
      text: `[timeout after ${timeoutSec}s]\n${shouldCompact ? compactCommandOutput(body, { command: cmdStr, exitCode: -1 }) : body}`.trim(),
      meta: { exitCode: -1, timedOut: true, cancelled: false, stdout, stderr, durationMs: res.durationMs, tier: res.tier },
    };
  }
  if (res.cancelled) {
    const body = `${stdout}${stderr ? "\n[stderr]\n" + stderr : ""}`.trim();
    return {
      ok: false,
      text: `[cancelled]\n${shouldCompact ? compactCommandOutput(body, { command: cmdStr, exitCode: -1 }) : body}`.trim(),
      meta: { exitCode: -1, timedOut: false, cancelled: true, stdout, stderr, durationMs: res.durationMs, tier: res.tier },
    };
  }
  const combined = `${stdout}${stderr ? "\n[stderr]\n" + stderr : ""}`.trim();
  const code = res.exitCode ?? (stderr && !stdout ? -1 : 0);
  const formatted = shouldCompact ? compactCommandOutput(combined, { command: cmdStr, exitCode: code }) : combined;
  return {
    ok: code === 0,
    text: `[exit ${code}]\n${formatted}`,
    meta: { exitCode: code, stdout, stderr, durationMs: res.durationMs, tier: res.tier },
  };
}

function buildSafeLineMatcher(patRaw) {
  if (patRaw.length > 256) {
    throw new Error("pattern too long (max 256 characters)");
  }
  const hasCatastrophicNestedQuantifier =
    /\([^)]*[+*?][^)]*\)[+*?{]|\([^)]*\|[^)]*\)[+*?{]|\*\*|\+\+|\?\?/.test(patRaw);

  if (!hasCatastrophicNestedQuantifier) {
    try {
      const re = new RegExp(patRaw, "i");
      return (line) => re.test(line);
    } catch {}
  }
  const needle = patRaw.toLowerCase();
  return (line) => line.toLowerCase().includes(needle);
}

function buildWholeTextPrefilter(patRaw) {
  if (!/\([^)]*[+*?][^)]*\)[+*?{]|\([^)]*\|[^)]*\)[+*?{]|\*\*|\+\+|\?\?/.test(patRaw)) {
    try {
      const flags = patRaw.includes("^") || patRaw.includes("$") ? "im" : "i";
      const re = new RegExp(patRaw, flags);
      return (txt) => re.test(txt);
    } catch {}
  }
  const needle = patRaw.toLowerCase();
  return (txt) => txt.toLowerCase().includes(needle);
}

function buildSafeGlobMatcher(patRaw) {
  const normalized = String(patRaw || "").replace(/\\/g, "/").trim().replace(/\*{3,}/g, "**");
  if (!normalized) {
    throw new Error("pattern must not be empty");
  }
  if (normalized.length > 256) {
    throw new Error("pattern too long (max 256 characters)");
  }
  if (!normalized.includes("*") && !normalized.includes("?")) {
    const needle = normalized.toLowerCase();
    return (relPath, baseName) =>
      relPath.toLowerCase().includes(needle) || baseName.toLowerCase().includes(needle);
  }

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
  const re = new RegExp(`^${regexSrc}$`, "i");
  const hasSlash = normalized.includes("/");
  return (relPath, baseName) => re.test(hasSlash ? relPath : baseName);
}

function parseConditionalReadToken(raw) {
  if (raw === undefined || raw === null) return null;
  let s = String(raw).trim().toLowerCase();
  if (!s) return null;
  if (s.startsWith("read_tag:")) s = s.slice(9).trim();
  else if (s.startsWith("read_token:")) s = s.slice(11).trim();
  const fullMatch = s.match(/^full:([0-9a-f]{16,64})$/);
  if (fullMatch) {
    return { scope: "full", hex: fullMatch[1], rangeStart: null, rangeEnd: null };
  }
  const rangeMatch = s.match(/^l(\d+)-(\d+):([0-9a-f]{16,64})$/);
  if (rangeMatch) {
    const rangeStart = Number(rangeMatch[1]);
    const rangeEnd = Number(rangeMatch[2]);
    if (!Number.isSafeInteger(rangeStart) || !Number.isSafeInteger(rangeEnd) || rangeStart < 1 || rangeEnd < rangeStart) {
      return null;
    }
    return { scope: "range", hex: rangeMatch[3], rangeStart, rangeEnd };
  }
  return null;
}

function formatLineRangeRead({
  buf,
  file,
  sha256Full,
  fileSize,
  bytesRead,
  start,
  end,
  stoppedEarly = false,
  incompleteRead = false,
  byteTruncated = false,
  cond = null,
}) {
  const meta = {
    filePath: file,
    sha256: sha256Full,
    sha256Short: sha256Full ? sha256Full.slice(0, 16) : null,
    bytes: fileSize,
    ...(incompleteRead ? { incompleteRead: true, bytesRead } : {}),
  };
  const text = buf.toString("utf-8");
  const lines = text.split(/\r?\n/);
  if (lines.length > 0 && text.endsWith("\n") && lines[lines.length - 1] === "") {
    lines.pop();
  }
  const totalLines = text.length === 0 ? 0 : lines.length;
  const actualEnd = Math.min(totalLines, end);
  const totalLabel = stoppedEarly
    ? `>=${totalLines}`
    : `${totalLines}${incompleteRead ? " (incomplete-read)" : byteTruncated ? " (byte-truncated)" : ""}`;
  if (totalLines === 0 || start > totalLines) {
    const emptyOut = incompleteRead
      ? `[lines ${start}-0 of ${totalLabel}]\n... [incomplete read: got ${bytesRead} of ${fileSize} bytes; file changed concurrently]`
      : `[lines ${start}-0 of ${totalLabel}]`;
    return { ok: true, text: emptyOut, meta };
  }
  const sliced = lines.slice(start - 1, actualEnd).map((line, i) => `${start + i}: ${line}`);
  let outText = `[lines ${start}-${actualEnd} of ${totalLabel}]\n${sliced.join("\n")}`;
  if (incompleteRead) {
    outText += `\n... [incomplete read: got ${bytesRead} of ${fileSize} bytes; file changed concurrently]`;
  }
  if (outText.length > MAX_SLICE_OUTPUT_CHARS) {
    outText = `${outText.slice(0, MAX_SLICE_OUTPUT_CHARS)}\n... [slice output truncated at ${MAX_SLICE_OUTPUT_CHARS} chars]`;
  } else if (!byteTruncated && sha256Full) {
    const readToken = `L${start}-${actualEnd}:${meta.sha256Short}`;
    meta.range = { start, end: actualEnd };
    meta.readToken = readToken;
    if (
      cond &&
      cond.scope === "range" &&
      cond.rangeStart === start &&
      cond.rangeEnd === actualEnd &&
      sha256Full.startsWith(cond.hex)
    ) {
      return {
        ok: true,
        text: `[UNCHANGED] read_tag:${readToken} bytes:${fileSize}`,
        meta: { ...meta, unchanged: true },
      };
    }
  }
  return { ok: true, text: outText, meta };
}

async function readSingleFile(args, workspaces, opts = {}) {
  const ceilingWorkspaces = Array.isArray(opts.ceilingWorkspaces) ? opts.ceilingWorkspaces : null;
  const file = await resolveSafePath(args.path, workspaces, ceilingWorkspaces ? { ceilingWorkspaces } : {});
  const cond = parseConditionalReadToken(args.if_sha256);
  const hasLineRange = args.start_line !== undefined || args.end_line !== undefined;
  const hardMaxBytes = Number(opts.hardMaxBytes || 2_000_000);
  const defaultMaxBytes = opts.defaultMaxBytes !== undefined
    ? Number(opts.defaultMaxBytes)
    : hasLineRange
      ? 2_000_000
      : 200_000;
  const maxBytes = Math.max(1, Math.min(Number(args.max_bytes || defaultMaxBytes), hardMaxBytes));
  const fh = await fs.open(file, "r");
  try {
    const st = await fh.stat();
    if (st.isDirectory()) {
      throw new Error(`Path is a directory: ${file}`);
    }

    const start = hasLineRange ? Math.max(1, Math.trunc(Number(args.start_line ?? 1)) || 1) : 1;
    const end = hasLineRange ? Math.max(start, Math.trunc(Number(args.end_line ?? start + 399)) || start + 399) : 0;

    if (hasLineRange && !args.max_bytes && st.size > READ_SHORT_CIRCUIT_CHUNK) {
      const toCap = Math.min(st.size, maxBytes);
      const chunks = [];
      let totalRead = 0;
      let newlinesSeen = 0;
      let stoppedEarly = false;
      let unexpectedEof = false;
      const chunkBuf = Buffer.allocUnsafe(READ_SHORT_CIRCUIT_CHUNK);
      while (totalRead < toCap) {
        const ask = Math.min(READ_SHORT_CIRCUIT_CHUNK, toCap - totalRead);
        const { bytesRead } = await fh.read(chunkBuf, 0, ask, totalRead);
        if (bytesRead === 0) {
          unexpectedEof = true;
          break;
        }
        const slice = Buffer.from(chunkBuf.subarray(0, bytesRead));
        chunks.push(slice);
        totalRead += bytesRead;
        for (let i = 0; i < slice.length; i++) {
          if (slice[i] === 10) newlinesSeen++;
        }
        if (newlinesSeen >= end && totalRead < st.size) {
          stoppedEarly = true;
          break;
        }
      }
      const prefixBuf = Buffer.concat(chunks, totalRead);
      const sha256Full = unexpectedEof ? null : await computeFileHandleSha256(fh, st.size, prefixBuf, totalRead);
      return formatLineRangeRead({
        buf: prefixBuf,
        file,
        sha256Full,
        fileSize: st.size,
        bytesRead: totalRead,
        start,
        end,
        stoppedEarly,
        incompleteRead: unexpectedEof,
        byteTruncated: (!stoppedEarly && st.size > maxBytes) || unexpectedEof,
        cond,
      });
    }

    const toRead = Math.min(st.size, maxBytes);
    const buf = Buffer.allocUnsafe(toRead);
    let offset = 0;
    while (offset < toRead) {
      const { bytesRead } = await fh.read(buf, offset, toRead - offset, offset);
      if (bytesRead === 0) break;
      offset += bytesRead;
    }
    const readSlice = buf.subarray(0, offset);
    const shortRead = offset !== toRead;
    const sha256Full = shortRead ? null : await computeFileHandleSha256(fh, st.size, readSlice, offset);
    const byteTruncated = st.size > maxBytes || shortRead;

    if (!hasLineRange) {
      const meta = {
        filePath: file,
        sha256: sha256Full,
        sha256Short: sha256Full ? sha256Full.slice(0, 16) : null,
        bytes: st.size,
        ...(shortRead ? { incompleteRead: true, bytesRead: offset } : {}),
      };
      if (!byteTruncated && sha256Full) {
        const readToken = `full:${meta.sha256Short}`;
        meta.readToken = readToken;
        if (cond && cond.scope === "full" && sha256Full.startsWith(cond.hex)) {
          return {
            ok: true,
            text: `[UNCHANGED] read_tag:${readToken} bytes:${st.size}`,
            meta: { ...meta, unchanged: true },
          };
        }
      }
      const text = readSlice.toString("utf-8");
      if (shortRead) {
        return {
          ok: true,
          text: `${text}\n... [incomplete read: got ${offset} of ${st.size} bytes; file changed concurrently]`,
          meta,
        };
      }
      if (st.size > maxBytes) {
        return { ok: true, text: `${text}\n... [truncated at ${maxBytes} of ${st.size} bytes]`, meta };
      }
      return { ok: true, text, meta };
    }

    return formatLineRangeRead({
      buf: readSlice,
      file,
      sha256Full,
      fileSize: st.size,
      bytesRead: offset,
      start,
      end,
      incompleteRead: shortRead,
      byteTruncated,
      cond,
    });
  } finally {
    await fh.close();
  }
}

async function runListDir(args, workspaces, resolveOpts = {}) {
  const dir = await resolveSafePath(args.path ?? ".", workspaces, resolveOpts);
  const st = await fs.stat(dir);
  if (!st.isDirectory()) return { ok: true, text: `${dir} (${st.size} bytes)` };
  const entries = await fs.readdir(dir, { withFileTypes: true });
  entries.sort((a, b) => Number(b.isDirectory()) - Number(a.isDirectory()) || a.name.localeCompare(b.name));
  const lines = [];
  for (const e of entries) {
    const childPath = path.join(dir, e.name);
    if (isSensitivePath(childPath)) continue;
    if (e.isSymbolicLink()) {
      const realChild = await fs.realpath(childPath).catch(() => null);
      if (realChild && isSensitivePath(realChild)) continue;
    }
    lines.push(e.isDirectory() ? `<DIR>  ${e.name}` : `       ${e.name}`);
  }
  return { ok: true, text: `${dir}\n` + (lines.length ? lines.join("\n") : "(empty)") };
}

async function runProjectTree(args, workspaces, opts = {}) {
  const ceilingWorkspaces = Array.isArray(opts.ceilingWorkspaces) ? opts.ceilingWorkspaces : null;
  const root = await resolveSafePath(args.path ?? ".", workspaces, ceilingWorkspaces ? { ceilingWorkspaces } : {});
  const realRoots = await getEffectiveRealRoots(workspaces, ceilingWorkspaces);
  const maxDepth = Math.max(0, Math.min(Number(args.max_depth ?? 3), 10));
  const lines = [];
  const visited = new Set([root]);
  const cachedRealpath = createRealpathCache();

  async function walk(dir, depth, prefix) {
    if (depth > maxDepth || lines.length >= 1500) return;
    let entries;
    try {
      entries = await fs.readdir(dir, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => Number(b.isDirectory()) - Number(a.isDirectory()) || a.name.localeCompare(b.name));
    for (const e of entries) {
      if (lines.length >= 1500) {
        lines.push(`${prefix}... (truncated at 1500 entries; narrow 'path' or reduce 'max_depth' to expand)`);
        return;
      }
      if (IGNORE_DIRS.has(e.name) && (e.isDirectory() || e.isSymbolicLink())) continue;
      const childPath = path.join(dir, e.name);
      if (e.isFile() && !e.isSymbolicLink()) {
        if (isSensitivePath(childPath)) continue;
        lines.push(`${prefix}${e.name}`);
        continue;
      }
      if (e.isDirectory() && !e.isSymbolicLink()) {
        if (visited.has(childPath)) continue;
        visited.add(childPath);
        lines.push(`${prefix}${e.name}/`);
        await walk(childPath, depth + 1, `${prefix}  `);
        continue;
      }
      const realChild = await cachedRealpath(childPath);
      if (!realChild || !isRealPathInsideRoots(realChild, realRoots)) continue;
      if (isSensitivePath(childPath) || isSensitivePath(realChild)) continue;
      let lst;
      try {
        lst = await fs.stat(realChild);
      } catch {
        continue;
      }
      if (lst.isDirectory()) {
        if (IGNORE_DIRS.has(e.name) || visited.has(realChild)) continue;
        visited.add(realChild);
        lines.push(`${prefix}${e.name}/`);
        await walk(realChild, depth + 1, `${prefix}  `);
      } else if (lst.isFile()) {
        lines.push(`${prefix}${e.name}`);
      }
    }
  }
  await walk(root, 0, "");
  return { ok: true, text: `${root}\n` + (lines.length ? lines.join("\n") : "(empty)") };
}

async function runGrepSearch(args, workspaces, opts = {}) {
  const ceilingWorkspaces = Array.isArray(opts.ceilingWorkspaces) ? opts.ceilingWorkspaces : null;
  const startPath = await resolveSafePath(args.path ?? ".", workspaces, ceilingWorkspaces ? { ceilingWorkspaces } : {});
  const realRoots = await getEffectiveRealRoots(workspaces, ceilingWorkspaces);
  const patRaw = String(args.pattern || "");
  if (!patRaw) throw new Error("pattern must not be empty");
  const defaultMax = Number(opts.defaultMaxResults || 100);
  const hardMax = Number(opts.hardMaxResults || 500);
  const maxResults = Math.max(1, Math.min(Number(args.max_results ?? defaultMax), hardMax));
  let matchLine = null;
  const getMatchLine = () => {
    if (!matchLine) matchLine = buildSafeLineMatcher(patRaw);
    return matchLine;
  };
  const wholePrefilter = buildWholeTextPrefilter(patRaw);

  const compactFormat = Boolean(opts.compactFormat);
  const hits = [];
  const groupedHits = compactFormat ? [] : null;
  let totalHitCount = 0;
  let visited = null;
  let cachedRealpath = null;
  let filesScanned = 0;
  let truncatedReason = "";
  const deadline = Date.now() + GREP_TIME_BUDGET_MS;

  const recordLimit = (reason) => {
    if (!truncatedReason) truncatedReason = reason;
  };

  const checkLimits = () => {
    if (totalHitCount >= maxResults && truncatedReason === "max_results") return true;
    if (filesScanned >= MAX_GREP_FILES) {
      recordLimit("max_files");
      return true;
    }
    if (Date.now() > deadline) {
      recordLimit("timeout");
      return true;
    }
    return Boolean(truncatedReason);
  };

  // Bounded per-request cache eliminates repeated prefilter/regex scans on identical file texts.
  const textMatchCache = new Map();

  function matchEntriesFromText(txt) {
    const cached = textMatchCache.get(txt);
    if (cached !== undefined) return cached;
    if (!wholePrefilter(txt)) {
      if (textMatchCache.size < MAX_GREP_REQ_CACHE_ENTRIES && txt.length <= MAX_GREP_REQ_CACHE_CHARS) {
        textMatchCache.set(txt, EMPTY_GREP_MATCHES);
      }
      return EMPTY_GREP_MATCHES;
    }
    const lineFn = getMatchLine();
    const lines = txt.split(/\r?\n/);
    const matched = [];
    for (let i = 0; i < lines.length; i++) {
      if (lineFn(lines[i])) {
        matched.push({ lineNo: i + 1, snippet: lines[i].slice(0, 200) });
        if (matched.length > maxResults) break;
      }
    }
    const result = matched.length ? matched : EMPTY_GREP_MATCHES;
    if (textMatchCache.size < MAX_GREP_REQ_CACHE_ENTRIES && txt.length <= MAX_GREP_REQ_CACHE_CHARS) {
      textMatchCache.set(txt, result);
    }
    return result;
  }

  function pushMatchedEntries(fp, matched) {
    if (!matched || !matched.length) return;
    if (compactFormat) {
      const taken = [];
      for (let m = 0; m < matched.length; m++) {
        if (totalHitCount >= maxResults) {
          recordLimit("max_results");
          break;
        }
        taken.push(matched[m]);
        totalHitCount++;
      }
      if (taken.length) {
        const displayPath = startStat && startStat.isDirectory()
          ? (path.relative(startPath, fp).replace(/\\/g, "/") || path.basename(fp))
          : fp;
        const linesOut = [displayPath];
        let prevLine = -1;
        for (const entry of taken) {
          if (prevLine > 0 && entry.lineNo > prevLine + 1) {
            linesOut.push("  --");
          }
          linesOut.push(`  ${entry.lineNo}: ${entry.snippet}`);
          prevLine = entry.lineNo;
        }
        groupedHits.push(linesOut.join("\n"));
      }
      return;
    }
    for (let m = 0; m < matched.length; m++) {
      if (totalHitCount >= maxResults) {
        recordLimit("max_results");
        break;
      }
      const entry = matched[m];
      hits.push(`${fp}:${entry.lineNo}: ${entry.snippet}`);
      totalHitCount++;
    }
  }

  async function scanFilesBatch(fileItems) {
    if (!fileItems.length) return [];
    const out = new Array(fileItems.length);
    let nextIdx = 0;
    const workerCount = Math.min(SEARCH_CONCURRENCY, fileItems.length);
    await Promise.all(
      Array.from({ length: workerCount }, async () => {
        const fastBuf = Buffer.allocUnsafe(READ_SHORT_CIRCUIT_CHUNK);
        while (nextIdx < fileItems.length) {
          const i = nextIdx++;
          const item = fileItems[i];
          const isEntry = item && typeof item === "object";
          const fp = isEntry ? item.fullPath : item;
          if ((isEntry && item.isBinary) || (!isEntry && BINARY_EXT_RE.test(fp))) {
            out[i] = null;
            continue;
          }
          const hotTxt = isEntry
            ? (item.hotText !== null ? item.hotText : fsIndexManager.getCachedTextByKey(item.lruKey))
            : fsIndexManager.getCachedTextDirect(fp);
          if (hotTxt !== null) {
            if (isEntry && item.hotText === null) item.hotText = hotTxt;
            out[i] = matchEntriesFromText(hotTxt);
            continue;
          }
          let txt = null;
          let fh = null;
          try {
            fh = await fs.open(fp, "r");
            const firstRead = await fh.read(fastBuf, 0, READ_SHORT_CIRCUIT_CHUNK, 0);
            if (firstRead.bytesRead < READ_SHORT_CIRCUIT_CHUNK) {
              const slice = fastBuf.subarray(0, firstRead.bytesRead);
              if (!slice.includes(0)) {
                txt = slice.toString("utf-8");
              }
            } else {
              const st = await fh.stat();
              if (st.isFile() && st.size <= DIFF_MAX_PREV_BYTES) {
                const fullBuf = Buffer.allocUnsafe(st.size);
                fastBuf.copy(fullBuf, 0, 0, firstRead.bytesRead);
                let pos = firstRead.bytesRead;
                while (pos < st.size) {
                  const r = await fh.read(fullBuf, pos, st.size - pos, pos);
                  if (r.bytesRead === 0) break;
                  pos += r.bytesRead;
                }
                const sub = fullBuf.subarray(0, pos);
                if (!sub.includes(0)) {
                  txt = sub.toString("utf-8");
                }
              }
            }
          } catch {
            txt = null;
          } finally {
            if (fh) await fh.close().catch(() => {});
          }
          if (txt === null) {
            out[i] = null;
            continue;
          }
          if (isEntry) fsIndexManager.putCachedTextByKey(item.lruKey, txt, item);
          else fsIndexManager.putCachedTextDirect(fp, txt);
          out[i] = matchEntriesFromText(txt);
        }
      })
    );
    return out;
  }

  const startStat = await fs.stat(startPath).catch(() => null);
  if (startStat && startStat.isFile()) {
    if (!isSensitivePath(startPath) && !BINARY_EXT_RE.test(startPath)) {
      filesScanned++;
      const [matched] = await scanFilesBatch([startPath]);
      pushMatchedEntries(startPath, matched);
    }
  } else if (startStat && startStat.isDirectory()) {
    const idxMatch = await fsIndexManager.getIndexedFilesForSubpath(realRoots, startPath, startStat.mtimeMs);
    if (idxMatch) {
      const subPrefix = idxMatch.relSub === "." ? "" : `${idxMatch.relSub}/`;
      const misses = [];
      const textEntries = idxMatch.textEntries;
      for (let idx = 0; idx < textEntries.length; idx++) {
        const e = textEntries[idx];
        if (subPrefix && !e.rel.startsWith(subPrefix)) continue;
        if (filesScanned + misses.length >= MAX_GREP_FILES) {
          recordLimit("max_files");
          break;
        }
        if (Date.now() > deadline) {
          recordLimit("timeout");
          break;
        }
        const hotTxt = e.hotText !== null ? e.hotText : fsIndexManager.getCachedTextByKey(e.lruKey);
        if (hotTxt !== null) {
          if (e.hotText === null) e.hotText = hotTxt;
          filesScanned++;
          const matched = matchEntriesFromText(hotTxt);
          if (matched.length > 0) {
            pushMatchedEntries(e.fullPath, matched);
            if (truncatedReason) break;
          }
        } else {
          misses.push(e);
        }
      }
      if (!truncatedReason && misses.length > 0) {
        for (let off = 0; off < misses.length; off += SEARCH_CONCURRENCY) {
          if (Date.now() > deadline) {
            recordLimit("timeout");
            break;
          }
          const chunk = misses.slice(off, off + SEARCH_CONCURRENCY);
          const scanResults = await scanFilesBatch(chunk);
          for (let i = 0; i < chunk.length; i++) {
            if (Date.now() > deadline) {
              recordLimit("timeout");
              break;
            }
            filesScanned++;
            pushMatchedEntries(chunk[i].fullPath, scanResults[i]);
            if (truncatedReason) break;
          }
          if (truncatedReason) break;
        }
      }
    } else {
      visited = new Set();
      cachedRealpath = createRealpathCache();
      let currentDirs = [startPath];
      for (let depth = 0; depth <= MAX_GREP_DEPTH && currentDirs.length && !checkLimits(); depth++) {
        const unvisitedDirs = [];
        for (const dir of currentDirs) {
          if (visited.has(dir)) continue;
          visited.add(dir);
          unvisitedDirs.push(dir);
        }
        if (!unvisitedDirs.length) break;

        const dirListings = await runBoundedPool(unvisitedDirs, SEARCH_CONCURRENCY, async (dir) => {
          try {
            const entries = await fs.readdir(dir, { withFileTypes: true });
            entries.sort((a, b) => a.name.localeCompare(b.name));
            return { dir, entries };
          } catch {
            return { dir, entries: [] };
          }
        });

        const levelItems = [];
        for (const listing of dirListings) {
          for (const e of listing.entries) {
            if (IGNORE_DIRS.has(e.name) && (e.isDirectory() || e.isSymbolicLink())) continue;
            levelItems.push({ dir: listing.dir, entry: e });
          }
        }

        const nextDirs = [];
        for (let off = 0; off < levelItems.length; off += SEARCH_BATCH_SIZE) {
          if (checkLimits()) break;
          const chunk = levelItems.slice(off, off + SEARCH_BATCH_SIZE);
          const resolved = await runBoundedPool(chunk, SEARCH_CONCURRENCY, async ({ dir, entry }) => {
            const childPath = path.join(dir, entry.name);
            if (entry.isFile() && !entry.isSymbolicLink()) {
              if (BINARY_EXT_RE.test(entry.name) || isSensitivePath(childPath)) return null;
              return { kind: "file", filePath: childPath };
            }
            if (entry.isDirectory() && !entry.isSymbolicLink()) {
              return { kind: "dir", realChild: childPath };
            }
            const realChild = await cachedRealpath(childPath);
            if (!realChild || !isRealPathInsideRoots(realChild, realRoots)) return null;
            let cst;
            try {
              cst = await fs.stat(realChild);
            } catch {
              return null;
            }
            if (cst.isDirectory()) {
              if (IGNORE_DIRS.has(entry.name)) return null;
              return { kind: "dir", realChild };
            }
            if (cst.isFile()) {
              if (BINARY_EXT_RE.test(entry.name) || isSensitivePath(realChild) || isSensitivePath(childPath)) return null;
              return { kind: "file", filePath: realChild };
            }
            return null;
          });

          const batchFiles = [];
          for (const item of resolved) {
            if (!item) continue;
            if (item.kind === "dir") {
              if (!visited.has(item.realChild)) nextDirs.push(item.realChild);
            } else {
              batchFiles.push(item.filePath);
            }
          }

          if (batchFiles.length) {
            const budget = MAX_GREP_FILES - filesScanned;
            if (budget <= 0) {
              recordLimit("max_files");
              break;
            }
            const filesToScan = batchFiles.slice(0, budget);
            const hitMaxFilesAfterChunk = batchFiles.length > budget;
            const scanResults = await scanFilesBatch(filesToScan);
            for (let i = 0; i < filesToScan.length; i++) {
              if (checkLimits()) break;
              filesScanned++;
              pushMatchedEntries(filesToScan[i], scanResults[i]);
              if (truncatedReason) break;
            }
            if (hitMaxFilesAfterChunk && !truncatedReason) {
              recordLimit("max_files");
            }
          }
          if (truncatedReason) break;
        }
        currentDirs = nextDirs;
      }
    }
  }

  const body = compactFormat
    ? (groupedHits.length ? groupedHits.join("\n") : "(no matches)")
    : (hits.length ? hits.join("\n") : "(no matches)");
  const notice = truncatedReason
    ? `\n... [truncated: ${truncatedReason} reached; narrow 'path' or refine 'pattern']`
    : "";
  return { ok: true, text: redactSensitiveText(body + notice) };
}

function scanIndexedEntries(idxMatch, matchPath, maxResults, hits, recordLimit) {
  const subPrefix = idxMatch.relSub === "." ? "" : `${idxMatch.relSub}/`;
  let entriesVisited = 0;
  for (const e of idxMatch.entries) {
    if (entriesVisited >= MAX_GREP_FILES) {
      recordLimit("max_entries");
      break;
    }
    if (subPrefix && !e.rel.startsWith(subPrefix)) continue;
    entriesVisited++;
    const relUnderStart = subPrefix ? e.rel.slice(subPrefix.length) : e.rel;
    if (!matchPath(relUnderStart, e.baseName)) continue;
    if (hits.length >= maxResults) {
      recordLimit("max_results");
      break;
    }
    hits.push(e.fullPath);
  }
}

async function resolveFindEntry(dir, entry, realRoots, cachedRealpath) {
  const childPath = path.join(dir, entry.name);
  if (entry.isFile() && !entry.isSymbolicLink()) {
    return isSensitivePath(childPath) ? null : { kind: "file", entry, childPath };
  }
  if (entry.isDirectory() && !entry.isSymbolicLink()) {
    return { kind: "dir", entry, realChild: childPath };
  }
  const realChild = await cachedRealpath(childPath);
  if (!realChild || !isRealPathInsideRoots(realChild, realRoots)) return null;
  let cst;
  try {
    cst = await fs.stat(realChild);
  } catch {
    return null;
  }
  if (isSensitivePath(realChild) || isSensitivePath(childPath)) return null;
  if (cst.isDirectory()) return IGNORE_DIRS.has(entry.name) ? null : { kind: "dir", entry, realChild };
  return cst.isFile() ? { kind: "file", entry, childPath } : null;
}

async function runFindFilesBfsFallback({ startPath, realRoots, matchPath, maxResults, hits, recordLimit, signal, deadline }) {
  const visited = new Set();
  const cachedRealpath = createRealpathCache();
  let entriesVisited = 0;
  let truncatedReason = "";
  const localRecordLimit = (reason) => {
    if (!truncatedReason) truncatedReason = reason;
    recordLimit(reason);
  };
  const checkLimits = () => {
    if (signal?.aborted) return true;
    if (hits.length >= maxResults && truncatedReason === "max_results") return true;
    if (entriesVisited >= MAX_GREP_FILES) {
      localRecordLimit("max_entries");
      return true;
    }
    if (Date.now() > deadline) {
      localRecordLimit("timeout");
      return true;
    }
    return Boolean(truncatedReason);
  };

  let currentDirs = [startPath];
  for (let depth = 0; depth <= MAX_GREP_DEPTH && currentDirs.length && !checkLimits(); depth++) {
    const unvisitedDirs = currentDirs.filter((dir) => {
      if (visited.has(dir)) return false;
      visited.add(dir);
      return true;
    });
    if (!unvisitedDirs.length) break;

    const dirListings = await runBoundedPool(unvisitedDirs, SEARCH_CONCURRENCY, async (dir) => {
      try {
        const entries = await fs.readdir(dir, { withFileTypes: true });
        entries.sort((a, b) => a.name.localeCompare(b.name));
        return { dir, entries };
      } catch {
        return { dir, entries: [] };
      }
    });

    const levelItems = [];
    for (const listing of dirListings) {
      for (const e of listing.entries) {
        if (IGNORE_DIRS.has(e.name) && (e.isDirectory() || e.isSymbolicLink())) continue;
        levelItems.push({ dir: listing.dir, entry: e });
      }
    }

    const nextDirs = [];
    for (let off = 0; off < levelItems.length; off += SEARCH_BATCH_SIZE) {
      if (checkLimits()) break;
      const budget = MAX_GREP_FILES - entriesVisited;
      if (budget <= 0) {
        localRecordLimit("max_entries");
        break;
      }
      const chunk = levelItems.slice(off, off + Math.min(SEARCH_BATCH_SIZE, budget));
      const resolved = await runBoundedPool(chunk, SEARCH_CONCURRENCY, ({ dir, entry }) =>
        resolveFindEntry(dir, entry, realRoots, cachedRealpath)
      );
      for (let i = 0; i < chunk.length && !checkLimits(); i++) {
        entriesVisited++;
        const item = resolved[i];
        if (!item) continue;
        if (item.kind === "dir") {
          if (!visited.has(item.realChild)) nextDirs.push(item.realChild);
          continue;
        }
        const relPath = path.relative(startPath, item.childPath).replace(/\\/g, "/");
        if (!matchPath(relPath, item.entry.name)) continue;
        if (hits.length >= maxResults) {
          localRecordLimit("max_results");
          break;
        }
        hits.push(item.childPath);
      }
      if (truncatedReason) break;
      if (off + chunk.length < levelItems.length && entriesVisited >= MAX_GREP_FILES) {
        localRecordLimit("max_entries");
        break;
      }
    }
    currentDirs = nextDirs;
  }
}

async function runFindFiles(args, workspaces, opts = {}) {
  const ceilingWorkspaces = Array.isArray(opts.ceilingWorkspaces) ? opts.ceilingWorkspaces : null;
  const startPath = await resolveSafePath(args.path ?? ".", workspaces, ceilingWorkspaces ? { ceilingWorkspaces } : {});
  const realRoots = await getEffectiveRealRoots(workspaces, ceilingWorkspaces);
  const defaultMax = Number(opts.defaultMaxResults || 100);
  const hardMax = Number(opts.hardMaxResults || 500);
  const maxResults = Math.max(1, Math.min(Number(args.max_results ?? defaultMax), hardMax));
  const matchPath = buildSafeGlobMatcher(args.pattern);
  const hits = [];
  let truncatedReason = "";
  const signal = opts.signal || null;
  const budgetMs = Number.isFinite(Number(opts.timeBudgetMs)) && Number(opts.timeBudgetMs) > 0
    ? Number(opts.timeBudgetMs)
    : GREP_TIME_BUDGET_MS;
  const deadline = Date.now() + budgetMs;
  const recordLimit = (reason) => {
    if (!truncatedReason) truncatedReason = reason;
  };

  if (signal?.aborted) {
    return { ok: false, text: "Error: find_files cancelled" };
  }

  const startStat = await fs.stat(startPath).catch(() => null);
  if (startStat && startStat.isDirectory()) {
    const warmIdx = fsIndexManager.getReadyIndexedFilesForSubpath(realRoots, startPath, startStat.mtimeMs);
    if (warmIdx) {
      scanIndexedEntries(warmIdx, matchPath, maxResults, hits, recordLimit);
    } else {
      const { queryNativeFileIndex } = await import("./fast-search.mjs");
      const nativeRes = await queryNativeFileIndex({
        startPath,
        realRoots,
        pattern: args.pattern,
        matchPath,
        maxResults,
        signal,
        deadline,
        stateDir: opts.stateDir || "",
        disableHostCommands: Boolean(opts.disableHostCommands),
      });
      if (nativeRes.cancelled || signal?.aborted) {
        return { ok: false, text: "Error: find_files cancelled" };
      }
      if (nativeRes.ok) {
        hits.push(...nativeRes.hits);
        if (nativeRes.truncated) recordLimit("max_results");
      } else if (nativeRes.budgetExhausted || Date.now() > deadline) {
        hits.push(...(nativeRes.hits || []));
        recordLimit("timeout");
      } else {
        const idxMatch = await fsIndexManager.getIndexedFilesForSubpath(realRoots, startPath, startStat.mtimeMs);
        if (signal?.aborted) return { ok: false, text: "Error: find_files cancelled" };
        if (idxMatch) {
          scanIndexedEntries(idxMatch, matchPath, maxResults, hits, recordLimit);
        } else {
          await runFindFilesBfsFallback({ startPath, realRoots, matchPath, maxResults, hits, recordLimit, signal, deadline });
        }
      }
    }
  }

  if (signal?.aborted) {
    return { ok: false, text: "Error: find_files cancelled" };
  }
  const body = hits.length ? hits.join("\n") : "(no files matched)";
  const notice = truncatedReason
    ? `\n... [truncated: ${truncatedReason} reached; narrow 'path' or refine 'pattern']`
    : "";
  return { ok: true, text: body + notice };
}

const GIT_HARDENED_CONFIG_ARGS = [
  "-c",
  "core.fsmonitor=false",
  "-c",
  "core.hooksPath=/dev/null",
  "-c",
  "core.sshCommand=false",
  "-c",
  "core.askPass=false",
  "-c",
  "core.pager=cat",
];

function unescapeGitConfigSubsection(raw) {
  let out = "";
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (ch === "\\" && i + 1 < raw.length) {
      i++;
      out += raw[i];
    } else {
      out += ch;
    }
  }
  return out;
}

async function resolveGitConfigFiles(cwd) {
  let dir = path.resolve(cwd);
  let dotGitPath = "";
  while (true) {
    const probe = path.join(dir, ".git");
    try {
      await fs.lstat(probe);
      dotGitPath = probe;
      break;
    } catch (err) {
      if (err?.code !== "ENOENT" && err?.code !== "ENOTDIR") {
        throw new Error("无法安全检查仓库 .git 元数据，已拒绝执行 git_diff");
      }
    }
    const parent = path.dirname(dir);
    if (parent === dir) return [];
    dir = parent;
  }

  let gitDir = dotGitPath;
  const st = await fs.lstat(dotGitPath);
  if (st.isFile()) {
    const rawPtr = await fs.readFile(dotGitPath, "utf-8");
    const m = /^gitdir:\s*(.+?)\s*$/m.exec(rawPtr);
    if (!m) {
      throw new Error("无法解析 .git 文件中的 gitdir，已拒绝执行 git_diff");
    }
    gitDir = path.resolve(path.dirname(dotGitPath), m[1]);
  } else if (!st.isDirectory()) {
    throw new Error("不支持的 .git 元数据类型，已拒绝执行 git_diff");
  }

  const configFiles = [path.join(gitDir, "config"), path.join(gitDir, "config.worktree")];
  try {
    const commonRaw = await fs.readFile(path.join(gitDir, "commondir"), "utf-8");
    const commonRel = commonRaw.trim();
    if (commonRel) {
      const commonDir = path.resolve(gitDir, commonRel);
      configFiles.push(path.join(commonDir, "config"));
    }
  } catch (err) {
    if (err?.code !== "ENOENT") {
      throw new Error("无法读取仓库 commondir，已拒绝执行 git_diff");
    }
  }
  return [...new Set(configFiles)];
}

async function collectGitFilterDisableArgs(cwd) {
  const configFiles = await resolveGitConfigFiles(cwd);
  const filterNames = new Set();

  for (const cfgFile of configFiles) {
    let text;
    try {
      text = await fs.readFile(cfgFile, "utf-8");
    } catch (err) {
      if (err?.code === "ENOENT") continue;
      throw new Error("无法读取仓库 .git/config 以禁用过滤器，已拒绝执行 git_diff");
    }
    for (const rawLine of text.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line || line.startsWith("#") || line.startsWith(";")) continue;
      if (/^\[\s*include(?:if\b[^\]]*)?\s*\]/i.test(line)) {
        throw new Error("仓库 git config 含 include/includeIf，无法确保外部过滤器已禁用，已拒绝执行 git_diff");
      }
      if (/^\[\s*filter\b/i.test(line)) {
        const m = /^\[\s*filter\s+"([^"\\]*(?:\\.[^"\\]*)*)"\s*\](?:\s*[#;].*)?$/i.exec(line);
        if (!m) {
          throw new Error("仓库 git config 含无法解析的 filter 段，已拒绝执行 git_diff");
        }
        const name = unescapeGitConfigSubsection(m[1]);
        if (!name || /[\r\n\0=]/.test(name)) {
          throw new Error("仓库 git config 含不安全的 filter 名称，已拒绝执行 git_diff");
        }
        filterNames.add(name);
      }
    }
  }

  const args = [];
  for (const name of filterNames) {
    args.push(
      "-c",
      `filter.${name}.clean=`,
      "-c",
      `filter.${name}.smudge=`,
      "-c",
      `filter.${name}.process=`,
      "-c",
      `filter.${name}.required=false`
    );
  }
  return args;
}

function runGitChild(gitArgs, cwd, signal = null, timeoutMs = GIT_DIFF_TIMEOUT_MS) {
  return new Promise((resolve, reject) => {
    const safeEnv = {
      ...buildSafeChildEnv(),
      GIT_CONFIG_NOSYSTEM: "1",
      GIT_TERMINAL_PROMPT: "0",
    };
    delete safeEnv.GIT_EXTERNAL_DIFF;
    delete safeEnv.GIT_SSH_COMMAND;
    delete safeEnv.GIT_ASKPASS;
    const child = spawn("git", gitArgs, {
      cwd,
      shell: false,
      env: safeEnv,
      windowsHide: true,
      stdio: ["ignore", "pipe", "pipe"],
    });
    const outChunks = [];
    const errChunks = [];
    let outBytes = 0;
    let errBytes = 0;
    const maxCap = 600_000;
    let settled = false;
    let timer = null;

    const cleanup = () => {
      if (timer) {
        clearTimeout(timer);
        timer = null;
      }
      if (signal) {
        signal.removeEventListener("abort", onAbort);
      }
    };

    const onAbort = () => {
      killProcessTree(child);
      if (!settled) {
        settled = true;
        cleanup();
        reject(new Error("git_diff cancelled"));
      }
    };

    if (signal) {
      if (signal.aborted) {
        onAbort();
        return;
      }
      signal.addEventListener("abort", onAbort, { once: true });
    }

    timer = setTimeout(() => {
      killProcessTree(child);
      if (!settled) {
        settled = true;
        cleanup();
        reject(new Error("git_diff timed out"));
      }
    }, timeoutMs);

    child.stdout.on("data", (chunk) => {
      if (outBytes < maxCap) {
        const take = chunk.subarray(0, maxCap - outBytes);
        outChunks.push(take);
        outBytes += take.length;
      }
    });
    child.stderr.on("data", (chunk) => {
      if (errBytes < 65536) {
        const take = chunk.subarray(0, 65536 - errBytes);
        errChunks.push(take);
        errBytes += take.length;
      }
    });
    child.on("error", (err) => {
      if (!settled) {
        settled = true;
        cleanup();
        reject(err);
      }
    });
    child.on("close", (code) => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve({
        code: code ?? -1,
        stdout: Buffer.concat(outChunks).toString("utf-8"),
        stderr: Buffer.concat(errChunks).toString("utf-8"),
      });
    });
  });
}

function stripSensitiveGitDiffSections(diffText, statOnly) {
  const raw = String(diffText || "");
  if (!raw) return raw;
  if (statOnly) {
    const lines = raw.split(/\r?\n/);
    const filtered = lines.filter((line) => {
      const m = line.match(/^\s*(.+?)\s+\|\s+(?:\d+|Bin\b)/);
      if (!m) return true;
      return !isSensitivePath(m[1].trim());
    });
    return filtered.join("\n");
  }
  const lines = raw.split(/\r?\n/);
  const out = [];
  let skippingSensitive = false;
  for (const line of lines) {
    const hdr = line.match(/^diff --git a\/(.+?) b\/(.+)$/);
    if (hdr) {
      const aPath = hdr[1];
      const bPath = hdr[2];
      if (isSensitivePath(aPath) || isSensitivePath(bPath) || isSensitiveGitArg(aPath) || isSensitiveGitArg(bPath)) {
        skippingSensitive = true;
        out.push("diff --git [omitted sensitive file]");
      } else {
        skippingSensitive = false;
        out.push(line);
      }
      continue;
    }
    if (!skippingSensitive) {
      out.push(line);
    }
  }
  return out.join("\n");
}

function truncateTextAtLineBoundary(text, maxBytes, expandHint = "") {
  const buf = Buffer.from(String(text || ""), "utf-8");
  if (buf.length <= maxBytes) return String(text || "");
  let sliced = buf.subarray(0, maxBytes).toString("utf-8");
  const lastNl = sliced.lastIndexOf("\n");
  if (lastNl > Math.floor(sliced.length * 0.5)) {
    sliced = sliced.slice(0, lastNl);
  }
  const suffix = expandHint ? `; ${expandHint}` : "";
  return `${sliced}\n... [truncated at ${maxBytes} of ${buf.length} bytes${suffix}]`;
}

async function runGitDiff(args, workspaces, signal = null, opts = {}) {
  if (opts.disableHostCommands) {
    return {
      ok: false,
      text: "Error: 拒绝执行：本机已禁用宿主命令 (disableHostCommands=true)，git_diff 外部进程调用已阻止。",
    };
  }
  const ceilingWorkspaces = Array.isArray(opts.ceilingWorkspaces) ? opts.ceilingWorkspaces : null;
  const resolveOpts = ceilingWorkspaces ? { ceilingWorkspaces } : {};
  const targetPath = await resolveSafePath(args.path ?? ".", workspaces, resolveOpts);
  const st = await fs.stat(targetPath);
  const cwd = st.isDirectory() ? targetPath : path.dirname(targetPath);
  const contextLines = Math.max(0, Math.min(Math.trunc(Number(args.context_lines ?? 3)), 20));
  const maxBytes = Math.max(1024, Math.min(Math.trunc(Number(args.max_bytes ?? 96000)), 500000));
  const staged = Boolean(args.staged);
  const statOnly = Boolean(args.stat_only);

  const safePathspecs = [];
  if (Array.isArray(args.paths)) {
    if (args.paths.length > 20) {
      throw new Error("paths must contain at most 20 items");
    }
    for (const rawP of args.paths) {
      const pStr = String(rawP || "").trim();
      if (!pStr || pStr.startsWith("-") || isSensitiveGitArg(pStr)) {
        throw new Error(`Invalid or sensitive pathspec: '${pStr}'`);
      }
      const absP = await resolveSafePath(pStr, workspaces, resolveOpts);
      const rel = path.relative(cwd, absP).replace(/\\/g, "/") || ".";
      if (rel.startsWith("..") || path.isAbsolute(rel)) {
        throw new Error(`Path '${pStr}' is outside git diff directory '${cwd}'`);
      }
      safePathspecs.push(rel);
    }
  } else if (st.isFile()) {
    safePathspecs.push(path.basename(targetPath));
  }

  let baseRef = "";
  if (args.base_ref !== undefined && args.base_ref !== null && String(args.base_ref).trim() !== "") {
    baseRef = String(args.base_ref).trim();
    if (baseRef.startsWith("-") || baseRef.includes(":") || !/^[A-Za-z0-9._/~^@-]{1,128}$/.test(baseRef)) {
      throw new Error(`Invalid base_ref: '${baseRef}'`);
    }
  }

  const filterDisableArgs = await collectGitFilterDisableArgs(cwd);
  const gitBaseArgs = [
    ...GIT_HARDENED_CONFIG_ARGS,
    ...filterDisableArgs,
    "-c",
    "core.quotepath=false",
    "-c",
    "diff.external=",
  ];
  const gitArgs = [
    ...gitBaseArgs,
    "diff",
    "--no-ext-diff",
    "--no-textconv",
    "--no-color",
    "--no-renames",
  ];
  if (statOnly) gitArgs.push("--stat");
  else gitArgs.push(`-U${contextLines}`);
  if (staged) gitArgs.push("--cached");
  if (baseRef) gitArgs.push(baseRef);
  if (safePathspecs.length > 0) {
    gitArgs.push("--", ...safePathspecs);
  }

  const diffRes = await runGitChild(gitArgs, cwd, signal);
  if (diffRes.code !== 0) {
    const errText = redactSensitiveText((diffRes.stderr || diffRes.stdout || "git diff failed").trim());
    return { ok: false, text: `git_diff failed (exit ${diffRes.code}):\n${errText}` };
  }

  let output = stripSensitiveGitDiffSections(diffRes.stdout, statOnly).trim();

  if (!staged && !baseRef && safePathspecs.length === 0) {
    const statusRes = await runGitChild(
      [...gitBaseArgs, "status", "--short", "--untracked-files=normal"],
      cwd,
      signal
    );
    if (statusRes.code === 0 && statusRes.stdout) {
      const untracked = [];
      for (const line of statusRes.stdout.split(/\r?\n/)) {
        if (!line.startsWith("?? ")) continue;
        const rel = line.slice(3).trim().replace(/^"(.*)"$/, "$1");
        if (!rel || isSensitivePath(rel)) continue;
        const firstSeg = rel.split(/[\\/]/)[0];
        if (IGNORE_DIRS.has(firstSeg)) continue;
        untracked.push(rel);
        if (untracked.length >= 50) break;
      }
      if (untracked.length > 0) {
        output = `${output ? `${output}\n\n` : ""}[untracked files]\n${untracked.join("\n")}`;
      }
    }
  }

  if (!output) {
    return { ok: true, text: "(no changes)" };
  }
  const redacted = redactSensitiveText(output);
  const hint = statOnly ? "narrow 'paths' to inspect remaining files" : "use stat_only=true or paths=[...] to inspect omitted files";
  return { ok: true, text: truncateTextAtLineBoundary(redacted, maxBytes, hint) };
}

async function runCodeOutline(args, workspaces, opts = {}) {
  const { OUTLINE_SUPPORTED_EXTS, extractCodeOutline, formatOutlineEntries } = await import("./outline.mjs");
  const ceilingWorkspaces = Array.isArray(opts.ceilingWorkspaces) ? opts.ceilingWorkspaces : null;
  const targetPath = await resolveSafePath(args.path ?? ".", workspaces, ceilingWorkspaces ? { ceilingWorkspaces } : {});
  const realRoots = await getEffectiveRealRoots(workspaces, ceilingWorkspaces);
  const maxFiles = Math.max(1, Math.min(Math.trunc(Number(args.max_files ?? 30)), 100));
  const maxDepth = Math.max(0, Math.min(Math.trunc(Number(args.max_depth ?? 4)), 10));
  const maxBytes = Math.max(1024, Math.min(Math.trunc(Number(args.max_bytes ?? 64000)), 200000));

  const st = await fs.stat(targetPath);
  const filesToOutline = [];
  let truncatedReason = "";

  if (st.isFile()) {
    if (isSensitivePath(targetPath)) {
      throw new Error(`拒绝访问：'${path.basename(targetPath)}' 命中敏感凭据文件保护规则`);
    }
    const ext = path.extname(targetPath).toLowerCase();
    if (!OUTLINE_SUPPORTED_EXTS.has(ext)) {
      return { ok: true, text: `${targetPath}: unsupported file extension '${ext || "(none)"}'` };
    }
    filesToOutline.push({ fullPath: targetPath, relLabel: path.basename(targetPath), ext, size: st.size });
  } else if (st.isDirectory()) {
    const visited = new Set([targetPath]);
    const cachedRealpath = createRealpathCache();
    let currentDirs = [targetPath];

    for (let depth = 0; depth <= maxDepth && currentDirs.length > 0 && filesToOutline.length < maxFiles; depth++) {
      const nextDirs = [];
      for (const dir of currentDirs) {
        let entries;
        try {
          entries = await fs.readdir(dir, { withFileTypes: true });
        } catch {
          continue;
        }
        entries.sort((a, b) => a.name.localeCompare(b.name));
        for (const e of entries) {
          if (filesToOutline.length >= maxFiles) {
            truncatedReason = "max_files";
            break;
          }
          if (IGNORE_DIRS.has(e.name) && (e.isDirectory() || e.isSymbolicLink())) continue;
          const childPath = path.join(dir, e.name);
          if (e.isDirectory() && !e.isSymbolicLink()) {
            if (!visited.has(childPath)) {
              visited.add(childPath);
              nextDirs.push(childPath);
            }
            continue;
          }
          let resolvedFile = childPath;
          if (e.isSymbolicLink()) {
            const realChild = await cachedRealpath(childPath);
            if (!realChild || !isRealPathInsideRoots(realChild, realRoots)) continue;
            const lst = await fs.stat(realChild).catch(() => null);
            if (!lst) continue;
            if (lst.isDirectory()) {
              if (!IGNORE_DIRS.has(e.name) && !visited.has(realChild)) {
                visited.add(realChild);
                nextDirs.push(realChild);
              }
              continue;
            }
            if (!lst.isFile()) continue;
            resolvedFile = realChild;
          } else if (!e.isFile()) {
            continue;
          }

          if (isSensitivePath(resolvedFile) || isSensitivePath(childPath)) continue;
          if (e.name.toLowerCase().endsWith(".min.js")) continue;
          const ext = path.extname(e.name).toLowerCase();
          if (!OUTLINE_SUPPORTED_EXTS.has(ext)) continue;
          const fst = await fs.stat(resolvedFile).catch(() => null);
          if (!fst || !fst.isFile() || fst.size > MAX_OUTLINE_FILE_BYTES) continue;
          const relLabel = path.relative(targetPath, childPath).replace(/\\/g, "/");
          filesToOutline.push({ fullPath: resolvedFile, relLabel, ext, size: fst.size });
        }
        if (truncatedReason) break;
      }
      currentDirs = nextDirs;
    }
  }

  if (filesToOutline.length === 0) {
    return { ok: true, text: "(no supported source files found)" };
  }

  const sections = [];
  for (const item of filesToOutline) {
    if (item.size > MAX_OUTLINE_FILE_BYTES) {
      sections.push(`${item.relLabel}: skipped (> ${MAX_OUTLINE_FILE_BYTES} bytes)`);
      continue;
    }
    const raw = await fs.readFile(item.fullPath, "utf-8");
    const totalLines = raw.length === 0 ? 0 : raw.split(/\r?\n/).length;
    const entries = extractCodeOutline(raw, item.ext);
    sections.push(formatOutlineEntries(item.relLabel, totalLines, entries));
  }

  let out = sections.join("\n\n");
  if (truncatedReason) {
    out += `\n... [truncated: ${truncatedReason} (${maxFiles}) reached; narrow 'path']`;
  }
  const redacted = redactSensitiveText(out);
  return { ok: true, text: truncateTextAtLineBoundary(redacted, maxBytes) };
}

function makeSearchOpts(ctx) {
  return {
    signal: ctx.state.signal || null,
    stateDir: ctx.state.stateDir || (ctx.state.checkpointsDir ? path.dirname(ctx.state.checkpointsDir) : ""),
    ceilingWorkspaces: ctx.ceilingWorkspaces,
    disableHostCommands: ctx.disableHostCommands,
  };
}

const TOOL_HANDLERS = {
  list_dir: ({ args, workspaces, resolveOpts }) => runListDir(args, workspaces, resolveOpts),
  async read_file({ args, workspaces, ceilingWorkspaces }) {
    const res = await readSingleFile(args, workspaces, { ceilingWorkspaces });
    if (res.meta?.unchanged) {
      return {
        ok: true,
        text: res.text,
        content: [{ type: "text", text: res.text }],
        meta: res.meta,
      };
    }
    const redacted = redactSensitiveText(res.text);
    const tagPart = res.meta?.readToken ? ` read_tag:${res.meta.readToken}` : "";
    const metaLine = res.meta?.sha256Short
      ? `[file_meta] sha256:${res.meta.sha256Short} bytes:${res.meta.bytes}${tagPart}`
      : `[file_meta] bytes:${res.meta?.bytes ?? 0} (sha256 skipped: >8MiB or incomplete read)`;
    return {
      ok: true,
      text: redacted,
      content: [
        { type: "text", text: redacted },
        { type: "text", text: metaLine },
      ],
      meta: res.meta,
    };
  },
  async read_files_batch({ args, workspaces, ceilingWorkspaces }) {
    if (!Array.isArray(args.files) || args.files.length < 1 || args.files.length > MAX_BATCH_READ_FILES) {
      throw new Error(`files must be an array of 1 to ${MAX_BATCH_READ_FILES} items`);
    }
    const total = args.files.length;
    const itemOutputs = await runBoundedPool(args.files, 5, async (item, idx) => {
      const itemObj = item && typeof item === "object" && !Array.isArray(item) ? item : {};
      const rawLabel = typeof itemObj.path === "string" && itemObj.path.trim() ? itemObj.path.trim() : `#${idx + 1}`;
      const safeLabel = redactSensitiveText(rawLabel);
      const header = `===== [${idx + 1}/${total}] ${safeLabel} =====`;
      try {
        if (!itemObj.path || typeof itemObj.path !== "string") {
          throw new Error("path is required");
        }
        const res = await readSingleFile(itemObj, workspaces, {
          defaultMaxBytes: 60_000,
          hardMaxBytes: 500_000,
          ceilingWorkspaces,
        });
        if (res.meta?.unchanged) {
          return {
            header,
            withToken: res.text,
            withoutToken: `[UNCHANGED] bytes:${res.meta.bytes}`,
          };
        }
        const safeBody = redactSensitiveText(res.text);
        const baseFooter = res.meta?.sha256Short
          ? `[sha256:${res.meta.sha256Short} | ${res.meta.bytes}B]`
          : `[${res.meta?.bytes ?? 0}B]`;
        const tagFooter = res.meta?.readToken
          ? `[sha256:${res.meta.sha256Short} | ${res.meta.bytes}B | read_tag:${res.meta.readToken}]`
          : baseFooter;
        return {
          header,
          withToken: `${safeBody}\n${tagFooter}`,
          withoutToken: `${safeBody}\n${baseFooter}`,
        };
      } catch (err) {
        const errBody = `[ERROR] ${redactSensitiveText(err.message)}`;
        return { header, withToken: errBody, withoutToken: errBody };
      }
    });
    let combined = itemOutputs.map((s) => `${s.header}\n${s.withToken}`).join("\n\n");
    if (combined.length > MAX_BATCH_READ_TOTAL_CHARS) {
      // Batch output truncated: withhold read_tag across the truncated batch so partial bodies cannot be reused.
      const safeCombined = itemOutputs.map((s) => `${s.header}\n${s.withoutToken}`).join("\n\n");
      combined = `${safeCombined.slice(0, MAX_BATCH_READ_TOTAL_CHARS)}\n... [batch output truncated at ${MAX_BATCH_READ_TOTAL_CHARS} chars; read_tag omitted]`;
    }
    return { ok: true, text: combined };
  },
  write_file: ({ args, effectiveState }) => executeWriteFile(args, effectiveState),
  edit_file: ({ args, effectiveState }) => executeEditFile(args, effectiveState, { runShell }),
  edit_files_batch: ({ args, effectiveState }) => executeEditFilesBatch(args, effectiveState, { runShell }),
  delete_file: ({ args, effectiveState }) => executeDeleteFile(args, effectiveState),
  project_tree: ({ args, workspaces, ceilingWorkspaces }) => runProjectTree(args, workspaces, { ceilingWorkspaces }),
  grep_search: ({ args, workspaces, ceilingWorkspaces }) => runGrepSearch(args, workspaces, { ceilingWorkspaces }),
  find_files: (ctx) => runFindFiles(ctx.args, ctx.workspaces, makeSearchOpts(ctx)),
  async search_batch(ctx) {
    const { args, workspaces, ceilingWorkspaces, resolveOpts } = ctx;
    const batchOpts = { ...makeSearchOpts(ctx), defaultMaxResults: 30, hardMaxResults: 200 };
    if (!Array.isArray(args.queries) || args.queries.length < 1 || args.queries.length > MAX_BATCH_SEARCH_QUERIES) {
      throw new Error(`queries must be an array of 1 to ${MAX_BATCH_SEARCH_QUERIES} items`);
    }
    const total = args.queries.length;
    const sections = await runBoundedPool(args.queries, 4, async (q, idx) => {
      const qObj = q && typeof q === "object" && !Array.isArray(q) ? q : {};
      const qType = String(qObj.type || "").trim();
      let summary = "";
      let body = "";
      try {
        if (qType === "grep" || qType === "find") {
          summary = `${qObj.pattern || ""}${qObj.path ? ` in ${qObj.path}` : ""}`;
          const search = qType === "grep" ? runGrepSearch : runFindFiles;
          body = (await search(qObj, workspaces, qType === "grep" ? { ...batchOpts, compactFormat: true } : batchOpts)).text;
        } else if (qType === "tree") {
          summary = `${qObj.path || "."}`;
          body = (await runProjectTree(qObj, workspaces, { ceilingWorkspaces })).text;
        } else if (qType === "list") {
          summary = `${qObj.path || "."}`;
          body = (await runListDir(qObj, workspaces, resolveOpts)).text;
        } else {
          summary = qType || "unknown";
          throw new Error(`Unsupported query type '${qType}' (expected 'grep', 'find', 'tree', or 'list')`);
        }
      } catch (err) {
        body = `[ERROR] ${err.message}`;
      }
      return `===== [${idx + 1}/${total}] ${qType || "unknown"} (${summary}) =====\n${body}`;
    });
    let combined = sections.join("\n\n");
    if (combined.length > MAX_BATCH_SEARCH_TOTAL_CHARS) {
      combined = `${combined.slice(0, MAX_BATCH_SEARCH_TOTAL_CHARS)}\n... [batch search output truncated at ${MAX_BATCH_SEARCH_TOTAL_CHARS} chars]`;
    }
    return { ok: true, text: redactSensitiveText(combined) };
  },
  async checkpoints({ args, state, workspaces, ceilingWorkspaces, effectiveState }) {
    const action = normalizeCheckpointAction(args);
    if (action === "list") {
      const items = await listCheckpoints({
        checkpointsDir: state.checkpointsDir,
        limit: args.limit,
        pathFilter: args.path_filter,
      });
      return { ok: true, text: items.length ? JSON.stringify(items, null, 2) : "(no checkpoints)" };
    }
    if (action !== "restore" && action !== "restore_batch") {
      throw new Error("action must be 'list', 'restore', or 'restore_batch'");
    }
    const latest = getCurrentState(state);
    if (latest?.policyInvalidated) {
      return { ok: false, text: "Error: Policy or connection state changed; operation cancelled." };
    }
    if (latest?.mode === "readonly") {
      return { ok: false, text: "Error: [READ-ONLY LOCKED] Gateway is in readonly mode; file mutations are disabled." };
    }
    if (action === "restore") {
      const res = await restoreCheckpoint({
        checkpointsDir: state.checkpointsDir,
        checkpointId: args.checkpoint_id,
        workspaces: latest.workspaces || workspaces,
        ceilingWorkspaces,
        getLiveState: effectiveState.getLiveState,
        signal: state.signal,
      });
      if (res?.meta?.filePath) fsIndexManager.invalidateFile(res.meta.filePath);
      return res;
    }
    const res = await restoreCheckpointsBatch({
      checkpointsDir: state.checkpointsDir,
      checkpointIds: args.checkpoint_ids,
      batchId: args.batch_id,
      workspaces: latest.workspaces || workspaces,
      ceilingWorkspaces,
      getLiveState: effectiveState.getLiveState,
      signal: state.signal,
    });
    if (Array.isArray(res?.meta?.files)) {
      for (const f of res.meta.files) {
        if (f?.filePath) fsIndexManager.invalidateFile(f.filePath);
      }
    }
    return res;
  },
  async run_command({ args, state, workspaces, resolveOpts, ceilingWorkspaces, disableHostCommands, effectiveState }) {
    const cwd = await resolveSafePath(args.cwd ?? ".", workspaces, resolveOpts);
    const latest = getCurrentState(state);
    if (latest?.policyInvalidated) {
      return { ok: false, text: "Error: Policy or connection state changed; operation cancelled." };
    }
    if (disableHostCommands || latest.disableHostCommands) {
      return { ok: false, text: "Error: 拒绝执行：本机已禁用宿主命令 (disableHostCommands=true)。" };
    }
    const cmdStr = String(args.command || "");
    const isSafeCmd = assessCommandRisk(cmdStr, "safe").riskLevel === "safe";
    if (latest?.mode === "readonly" && !isSafeCmd) {
      return { ok: false, text: "Error: [READ-ONLY LOCKED] Gateway is in readonly mode; only safe read-only commands are permitted." };
    }
    if ((await isReadOnlyWorkspacePath(cwd, latest.workspaces || workspaces, resolveOpts)) && !isSafeCmd) {
      return { ok: false, text: "Error: 拒绝执行：目标目录位于只读工作区 (readOnly) 内，仅允许严格只读命令。" };
    }
    const timeoutSec = Math.max(1, Math.min(Number(args.timeout_sec || 30), 300));
    try {
      return await runShell(cmdStr, cwd, timeoutSec, {
        signal: state.signal,
        compact: args.compact !== false,
        workspaces: latest.workspaces || workspaces,
        ceilingWorkspaces,
        getLiveState: effectiveState.getLiveState,
        disableHostCommands: Boolean(disableHostCommands || latest.disableHostCommands),
        mode: latest.mode,
      });
    } finally {
      fsIndexManager.markAllDirty();
    }
  },
  git_diff: ({ args, workspaces, state, ceilingWorkspaces, disableHostCommands }) =>
    runGitDiff(args, workspaces, state.signal, { ceilingWorkspaces, disableHostCommands }),
  code_outline: ({ args, workspaces, ceilingWorkspaces }) => runCodeOutline(args, workspaces, { ceilingWorkspaces }),
  code_diagnostics({ args, workspaces, state, liveState, ceilingWorkspaces, disableHostCommands, allowProjectDiagnostics, windowsSyntaxCheck, diagnostics }) {
    const gatewayMode = liveState?.mode === "readonly" || args?.__readonlyMode === true ? "readonly" : liveState?.mode || "auto";
    return diagnostics.runCodeDiagnostics(args, workspaces, {
      signal: state.signal || null,
      gatewayMode,
      ceilingWorkspaces,
      disableHostCommands,
      allowProjectDiagnostics,
      windowsSyntaxCheck,
    });
  },
  async system_info({ args, state, liveState, workspaces, ceilingWorkspaces, disableHostCommands, allowProjectDiagnostics, windowsSyntaxCheck, preflightEdits }) {
    const hasProjectPath =
      Boolean(args && typeof args === "object") &&
      Object.prototype.hasOwnProperty.call(args, "project_path") &&
      args.project_path !== undefined;
    let project = undefined;
    if (hasProjectPath) {
      if (state?.signal?.aborted) {
        return { ok: false, text: "Error: system_info cancelled" };
      }
      const initialRootsSig = JSON.stringify(getEnabledRoots(workspaces));
      const initialCeilingSig = JSON.stringify(getEnabledRoots(ceilingWorkspaces ?? workspaces));
      try {
        const { inspectProject } = await import("./project-inspect.mjs");
        project = await inspectProject(args.project_path, {
          workspaces,
          ceilingWorkspaces,
          signal: state.signal || null,
        });
      } catch (err) {
        if (state?.signal?.aborted || err?.code === "ECANCELLED") {
          return { ok: false, text: "Error: system_info cancelled" };
        }
        return { ok: false, text: `Error: ${redactSensitiveText(err?.message || "Project inspection failed.")}` };
      }
      if (state?.signal?.aborted) {
        return { ok: false, text: "Error: system_info cancelled" };
      }
      const postState = getCurrentState(state);
      if (postState?.policyInvalidated) {
        return { ok: false, text: "Error: Policy or connection state changed; operation cancelled." };
      }
      const postCeiling = getCeilingWorkspaces(postState) ?? postState.workspaces ?? [];
      if (
        JSON.stringify(getEnabledRoots(postState.workspaces || [])) !== initialRootsSig ||
        JSON.stringify(getEnabledRoots(postCeiling)) !== initialCeilingSig
      ) {
        return { ok: false, text: "Error: Workspace policy changed during project inspection; operation cancelled." };
      }
    }
    const workspacePolicies = sanitizeWorkspaces(workspaces)
      .filter((w) => w.enabled)
      .map(({ path: wsPath, readOnly, allowedWriteGlobs, forbiddenPaths }) => ({
        path: wsPath,
        readOnly,
        allowedWriteGlobs,
        forbiddenPaths,
      }));
    return {
      ok: true,
      text: JSON.stringify(
        {
          host: os.hostname(),
          platform: process.platform,
          arch: process.arch,
          node: process.version,
          mode: liveState.mode,
          ocrMode: state.ocrMode || "off",
          outputRedaction: true,
          disableHostCommands,
          allowProjectDiagnostics,
          windowsSyntaxCheckEnabled: Boolean(windowsSyntaxCheck),
          preflightEdits,
          hostShellIsolated: false,
          trustedLocalMcpServersCount: Number(state.mcpHubConfiguredServersCount || 0),
          hostCommandsScopeNote:
            "disableHostCommands blocks run_command, edit verify, external diagnostics, git_diff, native search processes, and Windows OCR. Trusted local MCP servers in local servers.json are managed separately and cannot be created/replaced/enabled remotely.",
          nativeFileIndex: (await import("./fast-search.mjs")).getNativeSearchInfo(),
          contextSummary: state.contextSummary || null,
          enabledWorkspaces: getEnabledRoots(workspaces),
          localWorkspaceCeiling: getEnabledRoots(ceilingWorkspaces ?? workspaces),
          workspacePolicies,
          ...(hasProjectPath ? { project } : {}),
        },
        null,
        2
      ),
    };
  },
};

export async function executeTool(name, args = {}, state) {
  const diagnostics = name === "code_diagnostics" ? await import("./diagnostics.mjs") : null;
  const liveState = getCurrentState(state);
  if (liveState.policyInvalidated) {
    return {
      ok: false,
      text: "Error: Policy or connection state changed; operation cancelled.",
    };
  }
  const workspaces = liveState.workspaces || [];
  const ceilingWorkspaces = getCeilingWorkspaces(liveState);
  const resolveOpts = ceilingWorkspaces ? { ceilingWorkspaces } : {};
  const disableHostCommands = Boolean(state?.disableHostCommands || liveState.disableHostCommands);
  const windowsSyntaxCheck =
    state?.windowsSyntaxCheck !== undefined && state?.windowsSyntaxCheck !== null
      ? state.windowsSyntaxCheck
      : liveState.windowsSyntaxCheck !== undefined && liveState.windowsSyntaxCheck !== null
        ? liveState.windowsSyntaxCheck
        : null;
  const statePreflight = hasOwn(state, "preflightEdits") ? state.preflightEdits : undefined;
  const livePreflight = hasOwn(liveState, "preflightEdits") ? liveState.preflightEdits : undefined;
  let preflightEdits;
  try {
    preflightEdits = resolvePreflightMode(statePreflight, livePreflight);
  } catch (err) {
    return { ok: false, text: `Error: ${err.message}` };
  }
  const allowProjectDiagnostics = Boolean(
    !windowsSyntaxCheck &&
      state?.allowProjectDiagnostics === true &&
      liveState.allowProjectDiagnostics !== false &&
      !disableHostCommands
  );
  const effectiveState = {
    ...state,
    mode: liveState.mode,
    workspaces,
    ...(ceilingWorkspaces ? { localWorkspaces: ceilingWorkspaces } : {}),
    disableHostCommands,
    allowProjectDiagnostics,
    windowsSyntaxCheck,
    preflightEdits,
    getLiveState: () => getCurrentState(state),
  };

  if (disableHostCommands && name === "run_command") {
    return {
      ok: false,
      text: "Error: 拒绝执行：本机已禁用宿主命令 (disableHostCommands=true)。",
    };
  }

  if (liveState?.mode === "readonly") {
    if (isMutatingFileToolCall(name, args)) {
      return {
        ok: false,
        text: "Error: [READ-ONLY LOCKED] Gateway is in readonly mode; file mutations are disabled.",
      };
    }
    if (name === "run_command" && assessCommandRisk(String(args?.command || ""), "safe").riskLevel !== "safe") {
      return {
        ok: false,
        text: "Error: [READ-ONLY LOCKED] Gateway is in readonly mode; only safe read-only commands are permitted.",
      };
    }
  }

  const handler = Object.prototype.hasOwnProperty.call(TOOL_HANDLERS, name) ? TOOL_HANDLERS[name] : null;
  if (!handler) {
    throw new Error(`Unknown tool: ${name}`);
  }
  return await handler({
    args,
    state,
    liveState,
    workspaces,
    ceilingWorkspaces,
    resolveOpts,
    disableHostCommands,
    allowProjectDiagnostics,
    windowsSyntaxCheck,
    preflightEdits,
    effectiveState,
    diagnostics,
  });
}
