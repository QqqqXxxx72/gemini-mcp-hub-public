// Two-tier command execution engine for approved non-safe commands (Tier 0 direct / Cold Shell):
// - Tier 0: Direct CreateProcess/exec (shell: false) for single binary invocations without shell metacharacters,
//   including Node v24 Windows npm/npx/pnpm *-cli.js direct execution (eliminates EINVAL & ~180ms PS startup).
// - Cold Shell: Isolated one-shot shell (powershell.exe / /bin/sh) for pipelines/quotes/moderate/high commands.
//   Strict read-only "safe" commands are executed natively in client/native-read-command.mjs with zero shell usage.
// - Head+Tail ring buffers prevent OOM on chatty commands while keeping start & end context.

import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { StringDecoder } from "node:string_decoder";
import { isErrorLine, stripAnsi } from "./command-compact.mjs";

const DEFAULT_HEAD_STDOUT = 8 * 1024;
const DEFAULT_TAIL_STDOUT = 24 * 1024;
const DEFAULT_MID_ERROR_STDOUT = 8 * 1024;
const DEFAULT_HEAD_STDERR = 4 * 1024;
const DEFAULT_TAIL_STDERR = 12 * 1024;
const DEFAULT_MID_ERROR_STDERR = 4 * 1024;
const MAX_EVICT_PARTIAL_CHARS = 1024;

const SHELL_SYNTAX_OR_META_RE = /[\r\n|&;><`\$\\(){}@\[\]%*?~]/;

// Builtins/aliases where PowerShell/sh handles them instead of direct .exe spawn on Windows
const WIN_SHELL_BUILTINS = new Set([
  "echo",
  "ls",
  "dir",
  "cat",
  "pwd",
  "cd",
  "pushd",
  "popd",
  "rm",
  "del",
  "rmdir",
  "rd",
  "md",
  "mkdir",
  "cp",
  "copy",
  "mv",
  "move",
  "ren",
  "rename",
  "type",
  "cls",
  "clear",
  "set",
  "env",
  "export",
  "unset",
  "exit",
  "true",
  "false",
  "sleep",
  "kill",
  "ps",
  "which",
  "tee",
  "touch",
  "head",
  "tail",
  "wc",
  "select",
  "sort",
]);

export class HeadTailBuffer {
  constructor(headMax = DEFAULT_HEAD_STDOUT, tailMax = DEFAULT_TAIL_STDOUT, midErrorMax = DEFAULT_MID_ERROR_STDOUT) {
    this.headMax = headMax;
    this.tailMax = tailMax;
    this.midErrorMax = midErrorMax;
    this.totalBytes = 0;
    this.headChunks = [];
    this.headBytes = 0;
    this.tailChunks = [];
    this.tailBytes = 0;
    this.overflowed = false;
    this._evictDecoder = new StringDecoder("utf-8");
    this._evictPartial = "";
    this._prevEvictLine = "";
    this._followEvictCount = 0;
    this._lastEvictLineWasCaptured = false;
    this.midErrorLines = [];
    this.midErrorBytes = 0;
    this.midErrorFull = midErrorMax <= 0;
  }

  _pushMidErrorLine(text) {
    if (this.midErrorFull || this.midErrorMax <= 0) return;
    const addBytes = Buffer.byteLength(text, "utf-8") + (this.midErrorLines.length > 0 ? 1 : 0);
    if (this.midErrorBytes + addBytes > this.midErrorMax) {
      this.midErrorFull = true;
      return;
    }
    this.midErrorLines.push(text);
    this.midErrorBytes += addBytes;
    if (this.midErrorBytes >= this.midErrorMax) {
      this.midErrorFull = true;
    }
  }

  _processEvictedLine(rawLine) {
    let clean = stripAnsi(rawLine);
    if (clean.indexOf("\r") !== -1) {
      const frames = clean.split("\r").filter(Boolean);
      clean = frames.length > 0 ? frames[frames.length - 1] : "";
    }
    if (isErrorLine(clean)) {
      if (this._prevEvictLine && !this._lastEvictLineWasCaptured) {
        const prevCapped =
          this._prevEvictLine.length > 240 ? `${this._prevEvictLine.slice(0, 237)}...` : this._prevEvictLine;
        this._pushMidErrorLine(prevCapped);
      }
      const errCapped = clean.length > 512 ? `${clean.slice(0, 509)}...` : clean;
      this._pushMidErrorLine(errCapped);
      this._followEvictCount = 2;
      this._lastEvictLineWasCaptured = true;
    } else if (this._followEvictCount > 0) {
      const folCapped = clean.length > 320 ? `${clean.slice(0, 317)}...` : clean;
      this._pushMidErrorLine(folCapped);
      this._followEvictCount--;
      this._lastEvictLineWasCaptured = true;
    } else {
      this._lastEvictLineWasCaptured = false;
    }
    this._prevEvictLine = clean;
  }

  _scanEvicted(slice) {
    if (this.midErrorFull || this.midErrorMax <= 0 || !slice || slice.length === 0) return;
    const chunk = this._evictDecoder.write(slice);
    if (!chunk) return;
    const combined = this._evictPartial + chunk;
    const lines = combined.split(/\r?\n/);
    let tail = lines.pop() ?? "";
    if (tail.length > MAX_EVICT_PARTIAL_CHARS) {
      lines.push(tail.slice(0, MAX_EVICT_PARTIAL_CHARS));
      tail = tail.slice(tail.length - MAX_EVICT_PARTIAL_CHARS);
    }
    this._evictPartial = tail;
    for (const rawLine of lines) {
      this._processEvictedLine(rawLine);
      if (this.midErrorFull) break;
    }
  }

  push(chunk) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), "utf-8");
    if (buf.length === 0) return;
    this.totalBytes += buf.length;

    if (!this.overflowed && this.headBytes < this.headMax) {
      const space = this.headMax - this.headBytes;
      if (buf.length <= space) {
        this.headChunks.push(buf);
        this.headBytes += buf.length;
        return;
      }
      this.headChunks.push(buf.subarray(0, space));
      this.headBytes += space;
      this.overflowed = true;
      const rest = buf.subarray(space);
      this._pushTail(rest);
      return;
    }

    this.overflowed = true;
    this._pushTail(buf);
  }

  _pushTail(buf) {
    if (buf.length >= this.tailMax) {
      for (const old of this.tailChunks) {
        this._scanEvicted(old);
      }
      if (buf.length > this.tailMax) {
        this._scanEvicted(buf.subarray(0, buf.length - this.tailMax));
      }
      this.tailChunks = [buf.subarray(buf.length - this.tailMax)];
      this.tailBytes = this.tailMax;
      return;
    }
    this.tailChunks.push(buf);
    this.tailBytes += buf.length;
    while (this.tailBytes > this.tailMax && this.tailChunks.length > 0) {
      const excess = this.tailBytes - this.tailMax;
      const first = this.tailChunks[0];
      if (first.length <= excess) {
        this._scanEvicted(first);
        this.tailChunks.shift();
        this.tailBytes -= first.length;
      } else {
        this._scanEvicted(first.subarray(0, excess));
        this.tailChunks[0] = first.subarray(excess);
        this.tailBytes -= excess;
      }
    }
  }

  toString() {
    if (!this.overflowed) {
      return Buffer.concat(this.headChunks, this.headBytes).toString("utf-8");
    }
    const omitted = Math.max(0, this.totalBytes - this.headBytes - this.tailBytes);
    const headStr = Buffer.concat(this.headChunks, this.headBytes).toString("utf-8");
    const tailStr = Buffer.concat(this.tailChunks, this.tailBytes).toString("utf-8");
    if (omitted === 0) return headStr + tailStr;
    let lines = this.midErrorLines;
    if (!this.midErrorFull && this._evictPartial && this.midErrorMax > 0) {
      let cleanPartial = stripAnsi(this._evictPartial);
      if (cleanPartial.indexOf("\r") !== -1) {
        const frames = cleanPartial.split("\r").filter(Boolean);
        cleanPartial = frames.length > 0 ? frames[frames.length - 1] : "";
      }
      const isErr = isErrorLine(cleanPartial);
      if (cleanPartial && (this._followEvictCount > 0 || isErr)) {
        const cap = isErr ? 512 : 320;
        const capped = cleanPartial.length > cap ? `${cleanPartial.slice(0, cap - 3)}...` : cleanPartial;
        const addBytes = Buffer.byteLength(capped, "utf-8") + (lines.length > 0 ? 1 : 0);
        if (this.midErrorBytes + addBytes <= this.midErrorMax || lines.length === 0) {
          lines = [...lines, capped];
        }
      }
    }
    if (lines.length > 0) {
      return (
        `${headStr}\n` +
        `... [omitted ${omitted} bytes in middle; captured ${lines.length} error/context lines] ...\n` +
        `${lines.join("\n")}\n` +
        `... [end of captured middle errors] ...\n` +
        `${tailStr}`
      );
    }
    return `${headStr}\n... [omitted ${omitted} bytes in middle] ...\n${tailStr}`;
  }
}

export function tokenizeDirectCommand(command) {
  const s = String(command || "").trim();
  if (!s) return null;

  // Reject any shell metacharacter, glob, variable expansion, escape, subexpression, or cmdlet hyphenation ambiguity
  // Allow `/` and `.` and `-` and `:` (e.g. paths/flags) outside quotes; reject `\` only if inside quotes or ambiguous
  const tokens = [];
  let i = 0;
  while (i < s.length) {
    while (i < s.length && /\s/.test(s[i])) i++;
    if (i >= s.length) break;

    const ch = s[i];
    if (ch === '"' || ch === "'") {
      const quote = ch;
      i++;
      let tok = "";
      while (i < s.length && s[i] !== quote) {
        const c = s[i];
        if (c === "\r" || c === "\n" || c === "`" || (quote === '"' && (c === "$" || c === "%"))) {
          return null;
        }
        tok += c;
        i++;
      }
      if (i >= s.length) return null; // unclosed quote
      i++;
      tokens.push(tok);
      if (i < s.length && !/\s/.test(s[i])) return null; // mixed quoted/unquoted token -> defer to shell
      continue;
    }

    let tok = "";
    while (i < s.length && !/\s/.test(s[i])) {
      const c = s[i];
      if (c === '"' || c === "'") return null;
      if (SHELL_SYNTAX_OR_META_RE.test(c)) {
        // Allow simple Windows drive paths like C:\foo\bar in arguments (index > 0), disallow in cmd[0] and disallow .. etc unless shell
        const isSafeWinSlashArg = c === "\\" && tokens.length > 0 && /^[A-Za-z]:\\/.test(tok + s.slice(i));
        if (!isSafeWinSlashArg) return null;
      }
      tok += c;
      i++;
    }
    tokens.push(tok);
  }

  if (tokens.length === 0) return null;
  const cmd0 = tokens[0].toLowerCase();
  if (WIN_SHELL_BUILTINS.has(cmd0)) return null;
  if (/^[a-z]+-[a-z]+/i.test(cmd0)) return null; // PowerShell Verb-Noun cmdlet
  return tokens;
}

const resolvedExeCache = new Map();

function findCliScriptNearDir(baseDir, relCandidates) {
  for (const rel of relCandidates) {
    const full = path.join(baseDir, rel);
    try {
      if (fs.existsSync(full)) return full;
    } catch {}
  }
  return null;
}

export function resolveDirectExecutable(cmd0) {
  const key = String(cmd0 || "");
  if (!key) return null;
  const cached = resolvedExeCache.get(key);
  if (cached !== undefined && cached.pathEnv === (process.env.PATH || process.env.Path || "")) {
    return cached.target;
  }

  const isWin = process.platform === "win32";
  const pathEnv = isWin ? process.env.PATH || process.env.Path || "" : process.env.PATH || "";
  let target = null;

  if (!isWin) {
    if (key.includes("/")) {
      if (fs.existsSync(key)) target = { bin: key, prefixArgs: [] };
    } else {
      for (const dir of pathEnv.split(":").filter(Boolean)) {
        const candidate = path.join(dir, key);
        try {
          fs.accessSync(candidate, fs.constants.X_OK);
          target = { bin: candidate, prefixArgs: [] };
          break;
        } catch {}
      }
    }
  } else {
    const lower = key.toLowerCase();
    // 1) Explicit Node v24 safe npm/npx/corepack -> invoke process.execPath directly on *-cli.js!
    if (lower === "npm" || lower === "npm.cmd") {
      const npmCli = findCliScriptNearDir(path.dirname(process.execPath), [
        "node_modules/npm/bin/npm-cli.js",
        "../lib/node_modules/npm/bin/npm-cli.js",
      ]);
      if (npmCli) target = { bin: process.execPath, prefixArgs: [npmCli] };
    } else if (lower === "npx" || lower === "npx.cmd") {
      const npxCli = findCliScriptNearDir(path.dirname(process.execPath), [
        "node_modules/npm/bin/npx-cli.js",
        "../lib/node_modules/npm/bin/npx-cli.js",
      ]);
      if (npxCli) target = { bin: process.execPath, prefixArgs: [npxCli] };
    } else if (lower === "node" || lower === "node.exe") {
      target = { bin: process.execPath, prefixArgs: [] };
    }

    if (!target) {
      const dirs = pathEnv.split(";").map((d) => d.trim()).filter(Boolean);
      const hasExt = /\.[a-z0-9]+$/i.test(lower);
      if (key.includes("\\") || key.includes("/")) {
        if (lower.endsWith(".exe") || lower.endsWith(".com")) {
          if (fs.existsSync(key)) target = { bin: key, prefixArgs: [] };
        }
      } else {
        const exts = hasExt ? [""] : [".exe", ".com"];
        outer: for (const dir of dirs) {
          for (const ext of exts) {
            if (hasExt && !lower.endsWith(".exe") && !lower.endsWith(".com")) continue;
            const candidate = path.join(dir, `${key}${ext}`);
            try {
              if (fs.statSync(candidate).isFile()) {
                target = { bin: candidate, prefixArgs: [] };
                break outer;
              }
            } catch {}
          }
          // Check global npm shims for pnpm/yarn/tsc/wrangler JS CLIs via adjacent node_modules only when .exe missing
          if (!hasExt && (lower === "pnpm" || lower === "yarn")) {
            const pkgCli = findCliScriptNearDir(dir, [
              `node_modules/${lower}/bin/${lower}.cjs`,
              `node_modules/${lower}/bin/${lower}.js`,
            ]);
            if (pkgCli) {
              target = { bin: process.execPath, prefixArgs: [pkgCli] };
              break;
            }
          }
        }
      }
    }
  }

  if (resolvedExeCache.size > 256) resolvedExeCache.clear();
  resolvedExeCache.set(key, { pathEnv, target });
  return target;
}

export class ShellExecutorPool {
  constructor({ buildEnv, killTree }) {
    this.buildEnv = buildEnv;
    this.killTree = killTree;
  }

  _runDirectOrCold({ bin, args, cwd, timeoutSec, signal, tier, shellFallback }) {
    return new Promise((resolve) => {
      if (signal?.aborted) {
        resolve({ exitCode: null, stdout: "", stderr: "Cancelled", timedOut: false, cancelled: true, durationMs: 0, tier });
        return;
      }

      const t0 = Date.now();
      const stdoutBuf = new HeadTailBuffer(DEFAULT_HEAD_STDOUT, DEFAULT_TAIL_STDOUT, DEFAULT_MID_ERROR_STDOUT);
      const stderrBuf = new HeadTailBuffer(DEFAULT_HEAD_STDERR, DEFAULT_TAIL_STDERR, DEFAULT_MID_ERROR_STDERR);
      const timeoutMs = Math.max(1000, Math.min(Number(timeoutSec || 30), 120) * 1000);

      let child;
      try {
        child = spawn(bin, args, {
          cwd,
          env: this.buildEnv(process.env),
          shell: false,
          windowsHide: true,
          detached: process.platform !== "win32",
        });
      } catch (err) {
        if (shellFallback) {
          shellFallback().then(resolve);
          return;
        }
        resolve({ exitCode: null, stdout: "", stderr: err.message, timedOut: false, cancelled: false, durationMs: Date.now() - t0, tier });
        return;
      }

      let finished = false;
      let timedOut = false;
      let cancelled = false;
      let sawOutput = false;

      const done = (code) => {
        if (finished) return;
        finished = true;
        clearTimeout(timer);
        if (signal && onAbort) signal.removeEventListener("abort", onAbort);
        resolve({
          exitCode: code,
          stdout: stdoutBuf.toString(),
          stderr: stderrBuf.toString(),
          timedOut,
          cancelled,
          durationMs: Date.now() - t0,
          tier,
        });
      };

      const timer = setTimeout(() => {
        timedOut = true;
        this.killTree(child);
        done(null);
      }, timeoutMs);
      timer.unref?.();

      const onAbort = () => {
        cancelled = true;
        this.killTree(child);
        done(null);
      };
      if (signal) signal.addEventListener("abort", onAbort, { once: true });

      child.stdout?.on("data", (c) => {
        sawOutput = true;
        stdoutBuf.push(c);
      });
      child.stderr?.on("data", (c) => {
        sawOutput = true;
        stderrBuf.push(c);
      });

      child.on("error", (err) => {
        if (finished) return;
        if (shellFallback && !sawOutput && !timedOut && !cancelled && (err.code === "ENOENT" || err.code === "EINVAL")) {
          finished = true;
          clearTimeout(timer);
          if (signal && onAbort) signal.removeEventListener("abort", onAbort);
          shellFallback().then(resolve);
          return;
        }
        stderrBuf.push(err.message);
        done(null);
      });

      child.on("close", (code) => {
        done(code);
      });
    });
  }

  _runColdShell(command, cwd, timeoutSec, signal) {
    const isWin = process.platform === "win32";
    const shell = isWin ? "powershell.exe" : "/bin/sh";
    const winPrefix =
      "try { [Console]::InputEncoding = [System.Text.UTF8Encoding]::new($false); [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); $OutputEncoding = [Console]::OutputEncoding } catch {}; ";
    const effectiveWinCmd = /^(?:pwd|get-location)$/i.test(String(command || "").trim())
      ? "[Console]::Out.WriteLine((Get-Location).ProviderPath)"
      : command;
    const shellArgs = isWin ? ["-NoProfile", "-NonInteractive", "-Command", `${winPrefix}${effectiveWinCmd}`] : ["-c", command];
    return this._runDirectOrCold({
      bin: shell,
      args: shellArgs,
      cwd,
      timeoutSec,
      signal,
      tier: "cold-shell",
      shellFallback: null,
    });
  }

  async run(command, cwd, timeoutSec = 30, opts = {}) {
    const signal = opts?.signal || null;

    // Tier 0: zero-metacharacter single executable direct invocation (shell: false)
    const tokens = tokenizeDirectCommand(command);
    if (tokens) {
      const target = resolveDirectExecutable(tokens[0]);
      if (target) {
        return await this._runDirectOrCold({
          bin: target.bin,
          args: [...target.prefixArgs, ...tokens.slice(1)],
          cwd,
          timeoutSec,
          signal,
          tier: "tier0-direct",
          shellFallback: () => this._runColdShell(command, cwd, timeoutSec, signal),
        });
      }
    }

    // Isolated one-shot cold shell
    return await this._runColdShell(command, cwd, timeoutSec, signal);
  }
}
