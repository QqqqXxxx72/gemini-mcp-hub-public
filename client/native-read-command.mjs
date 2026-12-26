// Native fixed read-only command executor (Node built-in APIs only).
// Zero ShellExecutorPool / exec / spawn invocations and zero shell fallback.

import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { parseNativeReadCommand } from "../shared/risk.mjs";
import { redactSensitiveText } from "../shared/sensitive.mjs";
import {
  getEffectiveRealRoots,
  isRealPathInsideRoots,
  isSensitivePath,
  resolveSafePath,
} from "./sandbox.mjs";

const MAX_LIST_ENTRIES = 200;
const MAX_LIST_SCAN = 1000;
const MAX_OUTPUT_BYTES = 32768;
const MAX_STDERR_BYTES = 16384;

function hasHiddenSegmentUnderRoots(targetPath, realRoots) {
  let bestRoot = null;
  let bestLen = -1;
  for (const r of realRoots) {
    if (!isRealPathInsideRoots(targetPath, [r], true)) continue;
    const len = String(r).length;
    if (len > bestLen) {
      bestLen = len;
      bestRoot = r;
    }
  }
  if (!bestRoot) return true;
  const rel = path.relative(bestRoot, targetPath);
  if (!rel) return false;
  return rel.split(/[\\/]+/).some((seg) => seg && seg.startsWith("."));
}

function truncateUtf8Bytes(rawText, maxBytes) {
  const s = String(rawText || "");
  const buf = Buffer.from(s, "utf-8");
  if (buf.length <= maxBytes) return s;
  const suffix = "\n... [truncated]";
  const budget = Math.max(0, maxBytes - Buffer.byteLength(suffix, "utf-8"));
  let end = budget;
  while (end > 0 && (buf[end] & 0xc0) === 0x80) {
    end--;
  }
  return `${buf.subarray(0, end).toString("utf-8")}${suffix}`;
}

function buildResult({
  ok,
  exitCode,
  stdout = "",
  stderr = "",
  timedOut = false,
  cancelled = false,
  durationMs = 0,
  timeoutSec = 30,
  compact = false,
  compactFn = null,
}) {
  const cleanOut = truncateUtf8Bytes(redactSensitiveText(stdout), MAX_OUTPUT_BYTES);
  const cleanErr = truncateUtf8Bytes(redactSensitiveText(stderr), MAX_STDERR_BYTES);
  if (timedOut) {
    const body = `${cleanOut}${cleanErr ? "\n[stderr]\n" + cleanErr : ""}`.trim();
    const formatted = compact && typeof compactFn === "function" ? compactFn(body) : body;
    return {
      ok: false,
      text: `[timeout after ${timeoutSec}s]\n${formatted}`.trim(),
      meta: {
        exitCode: -1,
        timedOut: true,
        cancelled: false,
        stdout: cleanOut,
        stderr: cleanErr,
        durationMs,
        tier: "native",
      },
    };
  }
  if (cancelled) {
    const body = `${cleanOut}${cleanErr ? "\n[stderr]\n" + cleanErr : ""}`.trim();
    const formatted = compact && typeof compactFn === "function" ? compactFn(body) : body;
    return {
      ok: false,
      text: `[cancelled]\n${formatted}`.trim(),
      meta: {
        exitCode: -1,
        timedOut: false,
        cancelled: true,
        stdout: cleanOut,
        stderr: cleanErr,
        durationMs,
        tier: "native",
      },
    };
  }
  const combined = `${cleanOut}${cleanErr ? "\n[stderr]\n" + cleanErr : ""}`.trim();
  const formatted = compact && typeof compactFn === "function" ? compactFn(combined) : combined;
  const code = Number.isInteger(exitCode) ? exitCode : ok ? 0 : -1;
  return {
    ok: Boolean(ok) && code === 0,
    text: `[exit ${code}]\n${formatted}`,
    meta: {
      exitCode: code,
      stdout: cleanOut,
      stderr: cleanErr,
      durationMs,
      tier: "native",
    },
  };
}

function readEffectivePolicy(opts) {
  const live = typeof opts?.getLiveState === "function" ? opts.getLiveState() : null;
  if (live?.policyInvalidated) {
    return { ok: false, error: "Policy or connection state changed; operation cancelled." };
  }
  const disableHostCommands = Boolean(opts?.disableHostCommands || live?.disableHostCommands);
  if (disableHostCommands) {
    return { ok: false, error: "拒绝执行：本机已禁用宿主命令 (disableHostCommands=true)。" };
  }
  const workspaces = Array.isArray(live?.workspaces)
    ? live.workspaces
    : Array.isArray(opts?.workspaces)
      ? opts.workspaces
      : [];
  const ceilingWorkspaces = Array.isArray(live?.localWorkspaces)
    ? live.localWorkspaces
    : Array.isArray(opts?.ceilingWorkspaces)
      ? opts.ceilingWorkspaces
      : null;
  return {
    ok: true,
    workspaces,
    ceilingWorkspaces,
    mode: live?.mode ?? opts?.mode ?? "auto",
  };
}

function isValidPlanObject(plan) {
  if (!plan || typeof plan !== "object" || Array.isArray(plan)) return false;
  if (plan.kind === "pwd" || plan.kind === "whoami" || plan.kind === "hostname" || plan.kind === "node_version") {
    return true;
  }
  if (plan.kind === "echo") {
    return Array.isArray(plan.args) && typeof plan.text === "string" && plan.args.every((a) => typeof a === "string");
  }
  if (plan.kind === "list_dir") {
    if (typeof plan.target !== "string" || !plan.target) return false;
    const reParsed = parseNativeReadCommand(plan.target === "." ? "ls" : `ls ${plan.target}`);
    return Boolean(reParsed && reParsed.kind === "list_dir" && reParsed.target === plan.target);
  }
  return false;
}

export async function executeNativeReadCommand(plan, opts = {}, deps = {}) {
  const fsImpl = deps.fsImpl || fs;
  const osImpl = deps.osImpl || os;
  const processVersion = deps.processVersion || process.version;
  const nowFn = deps.now || (() => Date.now());

  const t0 = nowFn();
  const timeoutSec = Math.max(1, Math.min(Number(opts?.timeoutSec || 30), 300));
  const deadlineMs = t0 + timeoutSec * 1000;
  const signal = opts?.signal || null;
  const compact = Boolean(opts?.compact);
  const compactFn = opts?.compactFn || null;

  const makeCancel = () =>
    buildResult({
      ok: false,
      exitCode: -1,
      stderr: "Cancelled",
      cancelled: true,
      durationMs: Math.max(0, nowFn() - t0),
      timeoutSec,
      compact,
      compactFn,
    });
  const makeTimeout = () =>
    buildResult({
      ok: false,
      exitCode: -1,
      stderr: `Timed out after ${timeoutSec}s`,
      timedOut: true,
      durationMs: Math.max(0, nowFn() - t0),
      timeoutSec,
      compact,
      compactFn,
    });
  const makeFail = (errMsg) =>
    buildResult({
      ok: false,
      exitCode: -1,
      stderr: errMsg,
      durationMs: Math.max(0, nowFn() - t0),
      timeoutSec,
      compact,
      compactFn,
    });

  if (!isValidPlanObject(plan)) {
    return makeFail("Invalid native read command plan");
  }
  if (signal?.aborted) return makeCancel();
  if (nowFn() > deadlineMs) return makeTimeout();

  try {
    const policy = readEffectivePolicy(opts);
    if (!policy.ok) return makeFail(policy.error);

    const resolveOpts = policy.ceilingWorkspaces ? { ceilingWorkspaces: policy.ceilingWorkspaces } : {};
    const realCwd = await resolveSafePath(opts?.cwd ?? ".", policy.workspaces, resolveOpts);
    if (signal?.aborted) return makeCancel();
    if (nowFn() > deadlineMs) return makeTimeout();

    const cwdStat = await fsImpl.stat(realCwd);
    if (!cwdStat.isDirectory()) {
      return makeFail(`Working directory is not a directory: ${realCwd}`);
    }

    let stdout = "";
    if (plan.kind === "pwd") {
      stdout = realCwd;
    } else if (plan.kind === "echo") {
      stdout = plan.text;
    } else if (plan.kind === "node_version") {
      stdout = String(processVersion || "");
    } else if (plan.kind === "hostname") {
      stdout = String(osImpl.hostname());
    } else if (plan.kind === "whoami") {
      stdout = String(osImpl.userInfo().username);
    } else if (plan.kind === "list_dir") {
      const targetCandidate = plan.target === "." ? realCwd : path.resolve(realCwd, plan.target);
      const realTarget = await resolveSafePath(targetCandidate, policy.workspaces, {
        ...resolveOpts,
        allowRoot: true,
        followFinalSymlink: true,
        blockSensitive: true,
        intent: "read",
      });
      if (signal?.aborted) return makeCancel();
      if (nowFn() > deadlineMs) return makeTimeout();

      const realRoots = await getEffectiveRealRoots(policy.workspaces, policy.ceilingWorkspaces);
      if (!isRealPathInsideRoots(realTarget, realRoots, true)) {
        return makeFail("拒绝访问：目标目录超出允许的工作区上限");
      }
      if (!isRealPathInsideRoots(realTarget, [realCwd], true)) {
        return makeFail("拒绝访问：目标目录越出当前工作目录");
      }
      if (isSensitivePath(opts?.cwd ?? ".") || isSensitivePath(targetCandidate) || isSensitivePath(realTarget)) {
        return makeFail("拒绝访问：路径命中敏感凭据保护规则");
      }
      if (
        hasHiddenSegmentUnderRoots(realCwd, realRoots) ||
        hasHiddenSegmentUnderRoots(realTarget, realRoots) ||
        (path.isAbsolute(String(opts?.cwd ?? "")) && isRealPathInsideRoots(path.resolve(String(opts.cwd)), realRoots, true) && hasHiddenSegmentUnderRoots(path.resolve(String(opts.cwd)), realRoots)) ||
        (isRealPathInsideRoots(targetCandidate, realRoots, true) && hasHiddenSegmentUnderRoots(targetCandidate, realRoots))
      ) {
        return makeFail("拒绝访问：不允许列出隐藏目录或经隐藏目录路径访问");
      }

      const targetStat = await fsImpl.stat(realTarget);
      if (!targetStat.isDirectory()) {
        return makeFail(`Not a directory: ${realTarget}`);
      }

      const dir = await fsImpl.opendir(realTarget);
      const collected = [];
      let scanned = 0;
      let truncNotice = "";
      try {
        while (true) {
          if (signal?.aborted) return makeCancel();
          if (nowFn() > deadlineMs) return makeTimeout();
          const e = await dir.read();
          if (!e) break;
          scanned++;
          if (scanned > MAX_LIST_SCAN) {
            truncNotice = `... [truncated: scan limit ${MAX_LIST_SCAN} reached]`;
            break;
          }
          if (!e?.name || e.name.startsWith(".")) continue;

          const childPath = path.join(realTarget, e.name);
          if (isSensitivePath(childPath)) continue;

          let isDir = e.isDirectory();
          if (e.isSymbolicLink()) {
            const realChild = await fsImpl.realpath(childPath).catch(() => null);
            if (!realChild) continue;
            if (!isRealPathInsideRoots(realChild, realRoots, true)) continue;
            if (isSensitivePath(realChild)) continue;
            if (hasHiddenSegmentUnderRoots(realChild, realRoots)) continue;
            const lst = await fsImpl.stat(realChild).catch(() => null);
            if (!lst) continue;
            isDir = lst.isDirectory();
          }

          if (collected.length >= MAX_LIST_ENTRIES) {
            truncNotice = `... [truncated at ${MAX_LIST_ENTRIES} entries]`;
            break;
          }
          collected.push({ isDir, name: e.name });
        }
      } finally {
        await dir.close?.().catch(() => {});
      }

      if (signal?.aborted) return makeCancel();
      if (nowFn() > deadlineMs) return makeTimeout();

      collected.sort((a, b) => Number(b.isDir) - Number(a.isDir) || a.name.localeCompare(b.name));
      const lines = collected.map((item) => (item.isDir ? `<DIR>  ${item.name}` : `       ${item.name}`));
      if (truncNotice) lines.push(truncNotice);
      stdout = lines.length ? lines.join("\n") : "(empty)";
    } else {
      return makeFail("Unsupported native read command kind");
    }

    if (signal?.aborted) return makeCancel();
    if (nowFn() > deadlineMs) return makeTimeout();

    const postPolicy = readEffectivePolicy(opts);
    if (!postPolicy.ok) return makeFail(postPolicy.error);

    return buildResult({
      ok: true,
      exitCode: 0,
      stdout,
      durationMs: Math.max(0, nowFn() - t0),
      timeoutSec,
      compact,
      compactFn,
    });
  } catch (err) {
    if (signal?.aborted) return makeCancel();
    if (nowFn() > deadlineMs) return makeTimeout();
    return makeFail(err?.message || String(err));
  }
}
