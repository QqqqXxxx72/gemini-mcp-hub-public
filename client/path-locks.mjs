// Per-path in-process concurrency locks with canonical Windows/alias key normalization and AbortSignal support.

import fsSync from "node:fs";
import fs from "node:fs/promises";
import path from "node:path";
import { promisify } from "node:util";

const realpathNative = fsSync.realpath?.native ? promisify(fsSync.realpath.native) : fs.realpath;
const pathQueues = new Map();

function stripExtendedPrefix(p) {
  if (process.platform !== "win32") return p;
  if (p.startsWith("\\\\?\\UNC\\")) return `\\\\${p.slice(8)}`;
  if (p.startsWith("\\\\?\\")) return p.slice(4);
  return p;
}

export async function resolveRealCanonicalPath(targetPath) {
  let probe = path.resolve(String(targetPath || "."));
  const tailParts = [];
  while (true) {
    try {
      const realBase = await realpathNative(probe);
      const cleanBase = stripExtendedPrefix(realBase);
      return tailParts.length ? path.join(cleanBase, ...tailParts.reverse()) : cleanBase;
    } catch (err) {
      if (err && err.code === "ENOENT") {
        const parent = path.dirname(probe);
        if (parent === probe) {
          return path.resolve(String(targetPath || "."));
        }
        tailParts.push(path.basename(probe));
        probe = parent;
        continue;
      }
      throw err;
    }
  }
}

export async function canonicalLockKey(targetPath) {
  const canonical = await resolveRealCanonicalPath(targetPath);
  const resolved = stripExtendedPrefix(path.resolve(canonical));
  const root = path.parse(resolved).root;
  const trimmed = resolved.length > root.length ? resolved.replace(/[\\/]+$/, "") : resolved;
  return process.platform === "win32" ? trimmed.toLowerCase() : trimmed;
}

function makeAbortError(signal) {
  const reason = signal?.reason;
  if (reason instanceof Error) return reason;
  const err = new Error(typeof reason === "string" && reason ? reason : "Operation aborted while waiting for path lock");
  err.name = "AbortError";
  return err;
}

function releaseSingleKey(key) {
  const state = pathQueues.get(key);
  if (!state) return;
  while (state.waiters.length > 0) {
    const next = state.waiters.shift();
    if (next.cancelled) continue;
    next.cleanup();
    let released = false;
    next.resolve(() => {
      if (released) return;
      released = true;
      releaseSingleKey(key);
    });
    return;
  }
  state.locked = false;
  pathQueues.delete(key);
}

function acquireSingleKey(key, signal) {
  if (signal?.aborted) {
    return Promise.reject(makeAbortError(signal));
  }
  let state = pathQueues.get(key);
  if (!state) {
    state = { locked: false, waiters: [] };
    pathQueues.set(key, state);
  }
  if (!state.locked) {
    state.locked = true;
    let released = false;
    return Promise.resolve(() => {
      if (released) return;
      released = true;
      releaseSingleKey(key);
    });
  }
  return new Promise((resolve, reject) => {
    const entry = {
      cancelled: false,
      resolve,
      reject,
      cleanup: () => {},
    };
    if (signal && typeof signal.addEventListener === "function") {
      const onAbort = () => {
        if (entry.cancelled) return;
        entry.cancelled = true;
        const idx = state.waiters.indexOf(entry);
        if (idx >= 0) state.waiters.splice(idx, 1);
        if (!state.locked && state.waiters.length === 0) {
          pathQueues.delete(key);
        }
        entry.cleanup();
        reject(makeAbortError(signal));
      };
      signal.addEventListener("abort", onAbort, { once: true });
      entry.cleanup = () => {
        try {
          signal.removeEventListener("abort", onAbort);
        } catch {}
      };
    }
    state.waiters.push(entry);
  });
}

export async function withPathLocks(targetPaths, fn, { signal = null } = {}) {
  const rawList = Array.isArray(targetPaths) ? targetPaths : [targetPaths];
  const uniqueKeys = [];
  const seen = new Set();
  const rawKeys = await Promise.all(rawList.filter(Boolean).map((p) => canonicalLockKey(p)));
  for (const k of rawKeys) {
    if (!seen.has(k)) {
      seen.add(k);
      uniqueKeys.push(k);
    }
  }
  uniqueKeys.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

  const releases = [];
  try {
    for (const key of uniqueKeys) {
      const release = await acquireSingleKey(key, signal);
      releases.push(release);
    }
    return await fn(uniqueKeys);
  } finally {
    for (let i = releases.length - 1; i >= 0; i--) {
      try {
        releases[i]();
      } catch {}
    }
  }
}
