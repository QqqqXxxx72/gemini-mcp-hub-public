// Local Stdio MCP child transport for McpHub.

import { expandTemplateStr } from "./mcp-util.mjs";
import { spawn } from "node:child_process";
import { redactSensitiveText } from "../shared/sensitive.mjs";
import { buildSafeChildEnv, killProcessTree } from "./proc-util.mjs";
import { resolveDirectExecutable } from "./shell-pool.mjs";

const MAX_TOOLS_PAGES = 20;
const DEFAULT_START_TIMEOUT_MS = 30000;

export function buildServerEnv(extraEnv = {}, vars = {}, buildSafeChildEnvFn = null) {
  const env = buildSafeChildEnvFn ? buildSafeChildEnvFn(process.env) : { ...process.env };
  if (process.platform === "win32") {
    for (const k of [
      "PATH",
      "Path",
      "ComSpec",
      "SystemRoot",
      "SYSTEMROOT",
      "USERPROFILE",
      "LOCALAPPDATA",
      "APPDATA",
      "TEMP",
      "TMP",
      "PROGRAMFILES",
      "PROGRAMFILES(X86)",
      "ProgramFiles",
      "ProgramFiles(x86)",
    ]) {
      if (process.env[k] !== undefined && env[k] === undefined) {
        env[k] = process.env[k];
      }
    }
  }
  if (extraEnv && typeof extraEnv === "object") {
    for (const [k, v] of Object.entries(extraEnv)) {
      if (v === undefined || v === null) continue;
      env[k] = expandTemplateStr(v, vars);
    }
  }
  return env;
}

export class StdioMcpServer {
  constructor(id, cfg, opts = {}) {
    this.id = id;
    this.cfg = cfg;
    this.projectRoot = opts.projectRoot || process.cwd();
    this.vars = opts.vars || {};
    this.child = null;
    this.rl = null;
    this._instance = null;
    this.nextId = 1;
    this.pending = new Map();
    this.readyPromise = null;
    this.stopped = false;
    this.tools = [];
  }

  _cleanupInstancePending(instance, reason) {
    if (!instance?.pending) return;
    for (const [id, entry] of instance.pending.entries()) {
      clearTimeout(entry.timer);
      entry.reject(new Error(reason));
      instance.pending.delete(id);
    }
  }

  async _teardownInstance(instance, reason = `MCP server '${this.id}' stopped`, waitForExit = false) {
    if (!instance) return;
    const wasCurrent = this._instance === instance;
    if (wasCurrent) {
      this._instance = null;
      this.child = null;
      this.rl = null;
      this.readyPromise = null;
      this.pending = new Map();
    }
    this._cleanupInstancePending(instance, reason);
    try {
      instance.rl?.close();
    } catch {}
    instance.rl = null;
    const child = instance.child;
    if (!instance.closed) {
      instance.closed = true;
      instance.child = null;
      if (child) {
        try {
          child.stdin?.end();
        } catch {}
        killProcessTree(child);
      }
    }
    if (waitForExit && child) {
      await new Promise((resolve) => {
        let settled = false;
        let waitTimer = null;
        const done = () => {
          if (settled) return;
          settled = true;
          if (waitTimer) clearTimeout(waitTimer);
          child.removeListener("exit", done);
          resolve();
        };
        if (child.exitCode !== null || child.signalCode !== null) {
          resolve();
          return;
        }
        child.once("exit", done);
        waitTimer = setTimeout(done, 1500);
      });
    }
  }

  _sendToInstance(instance, payload) {
    const child = instance?.child;
    if (!child || !child.stdin || child.stdin.destroyed) {
      throw new Error(`MCP server '${this.id}' stdin is not writable`);
    }
    child.stdin.write(`${JSON.stringify(payload)}\n`);
  }

  _sendCancelNotification(instance, requestId, reason = "Cancelled by caller") {
    if (!instance || instance.closed || !instance.initialized || !instance.serverSupportsCancel) return;
    if (requestId === undefined || requestId === null) return;
    try {
      this._sendToInstance(instance, {
        jsonrpc: "2.0",
        method: "notifications/cancelled",
        params: {
          requestId,
          reason: redactSensitiveText(String(reason || "Cancelled by caller")).slice(0, 200),
        },
      });
    } catch {}
  }

  ensureStarted() {
    if (this.stopped) {
      return Promise.reject(new Error(`MCP server '${this.id}' is stopped`));
    }
    if (this.readyPromise) return this.readyPromise;
    this.readyPromise = this._startInternal().catch((err) => {
      this.readyPromise = null;
      throw err;
    });
    return this.readyPromise;
  }

  async _startInternal() {
    const { default: readline } = await import("node:readline");
    const rawCmd = String(this.cfg.command || "").trim();
    if (!rawCmd) {
      throw new Error(`MCP server '${this.id}' is missing 'command'`);
    }
    const args = Array.isArray(this.cfg.args) ? this.cfg.args : [];
    const resolved = resolveDirectExecutable(rawCmd);
    const cmd = resolved ? resolved.bin : rawCmd === "node" ? process.execPath : rawCmd;
    const spawnArgs = resolved ? [...resolved.prefixArgs, ...args] : args;
    const cwd = this.cfg.cwd || this.projectRoot;
    const env = buildServerEnv(this.cfg.env, this.vars, buildSafeChildEnv);
    const isWin = process.platform === "win32";

    const child = spawn(cmd, spawnArgs, {
      cwd,
      env,
      windowsHide: true,
      stdio: ["pipe", "pipe", "pipe"],
      detached: !isWin,
    });
    const instance = {
      child,
      rl: null,
      pending: new Map(),
      initialized: false,
      serverSupportsCancel: this.cfg.supportsCancel !== false,
      closed: false,
    };
    this._instance = instance;
    this.child = child;
    this.pending = instance.pending;

    child.on("error", (err) => {
      instance.closed = true;
      if (this._instance === instance) {
        this._instance = null;
        this.child = null;
        this.rl = null;
        this.readyPromise = null;
        this.pending = new Map();
      }
      try {
        instance.rl?.close();
      } catch {}
      instance.rl = null;
      this._cleanupInstancePending(instance, `MCP server '${this.id}' process error: ${err.message}`);
    });

    child.on("exit", (code, signal) => {
      instance.closed = true;
      if (this._instance === instance) {
        this._instance = null;
        this.child = null;
        this.rl = null;
        this.readyPromise = null;
        this.pending = new Map();
      }
      try {
        instance.rl?.close();
      } catch {}
      instance.rl = null;
      this._cleanupInstancePending(instance, `MCP server '${this.id}' exited (code=${code}, signal=${signal})`);
    });

    child.stderr.on("data", (chunk) => {
      const text = chunk.toString("utf-8").trim();
      if (text) {
        for (const line of text.split(/\r?\n/)) {
          if (line.trim()) console.error(`[hub:${this.id}] ${redactSensitiveText(line)}`);
        }
      }
    });

    try {
      const rl = readline.createInterface({ input: child.stdout, crlfDelay: Infinity });
      instance.rl = rl;
      if (this._instance === instance) {
        this.rl = rl;
      }
      rl.on("line", (line) => {
        if (instance.closed) return;
        const trimmed = line.trim();
        if (!trimmed) return;
        let msg;
        try {
          msg = JSON.parse(trimmed);
        } catch {
          return;
        }
        if (!msg || typeof msg !== "object") return;

        if (msg.id !== undefined && msg.method === undefined) {
          const entry = instance.pending.get(msg.id);
          if (!entry) return;
          clearTimeout(entry.timer);
          instance.pending.delete(msg.id);
          if (msg.error) {
            entry.reject(new Error(msg.error.message || JSON.stringify(msg.error)));
          } else {
            entry.resolve(msg.result);
          }
          return;
        }

        if (msg.id !== undefined && typeof msg.method === "string") {
          try {
            if (msg.method === "ping") {
              this._sendToInstance(instance, { jsonrpc: "2.0", id: msg.id, result: {} });
            } else if (msg.method === "roots/list") {
              this._sendToInstance(instance, { jsonrpc: "2.0", id: msg.id, result: { roots: [] } });
            } else {
              this._sendToInstance(instance, {
                jsonrpc: "2.0",
                id: msg.id,
                error: { code: -32601, message: `Method not supported by client: ${msg.method}` },
              });
            }
          } catch {}
        }
      });

      const startTimeoutMs = Math.max(5000, Number(this.cfg.startTimeoutSec || 30) * 1000);
      const deadlineAt = Date.now() + startTimeoutMs;
      const remStartMs = () => Math.max(1, deadlineAt - Date.now());
      const initRes = await this._rawRequest(
        "initialize",
        {
          protocolVersion: "2025-03-26",
          capabilities: {},
          clientInfo: { name: "gemini-mcp-hub", version: "1.0.0" },
        },
        remStartMs(),
        null,
        instance
      );
      if (initRes?.capabilities?.cancellation === false) {
        instance.serverSupportsCancel = false;
      }
      this._sendToInstance(instance, { jsonrpc: "2.0", method: "notifications/initialized" });
      instance.initialized = true;

      const tools = [];
      let cursor = undefined;
      for (let page = 0; page < MAX_TOOLS_PAGES; page++) {
        if (Date.now() >= deadlineAt) {
          throw new Error(`MCP server '${this.id}' initialization timed out during tools/list`);
        }
        const listRes = await this._rawRequest("tools/list", cursor ? { cursor } : {}, remStartMs(), null, instance);
        if (Array.isArray(listRes?.tools)) {
          tools.push(...listRes.tools);
        }
        if (!listRes?.nextCursor) break;
        cursor = listRes.nextCursor;
      }
      if (this._instance === instance) {
        this.tools = tools;
      }
      return tools;
    } catch (err) {
      await this._teardownInstance(
        instance,
        `MCP server '${this.id}' initialization failed: ${err?.message || String(err)}`,
        true
      );
      throw err;
    }
  }

  _send(payload) {
    this._sendToInstance(this._instance, payload);
  }

  _rawRequest(method, params = {}, timeoutMs = DEFAULT_START_TIMEOUT_MS, signal = null, targetInstance = this._instance) {
    return new Promise((resolve, reject) => {
      if (signal?.aborted) {
        reject(new Error(`MCP server '${this.id}' request '${method}' aborted`));
        return;
      }
      if (!targetInstance || targetInstance.closed || !targetInstance.child || targetInstance.child.killed) {
        reject(new Error(`MCP server '${this.id}' is not running`));
        return;
      }
      const id = this.nextId++;
      let onAbort = null;
      const cleanup = () => {
        if (onAbort && signal) {
          signal.removeEventListener("abort", onAbort);
          onAbort = null;
        }
      };
      const timer = setTimeout(() => {
        cleanup();
        targetInstance.pending.delete(id);
        if (method !== "initialize") {
          this._sendCancelNotification(targetInstance, id, `Request '${method}' timed out`);
        }
        reject(new Error(`MCP server '${this.id}' request '${method}' timed out after ${Math.round(timeoutMs / 1000)}s`));
      }, timeoutMs);

      if (signal) {
        onAbort = () => {
          clearTimeout(timer);
          cleanup();
          targetInstance.pending.delete(id);
          if (method !== "initialize") {
            this._sendCancelNotification(targetInstance, id, `Request '${method}' aborted by caller`);
          }
          reject(new Error(`MCP server '${this.id}' request '${method}' aborted`));
        };
        signal.addEventListener("abort", onAbort, { once: true });
      }

      targetInstance.pending.set(id, {
        resolve: (val) => {
          cleanup();
          resolve(val);
        },
        reject: (err) => {
          cleanup();
          reject(err);
        },
        timer,
      });
      try {
        this._sendToInstance(targetInstance, { jsonrpc: "2.0", id, method, params });
      } catch (err) {
        clearTimeout(timer);
        cleanup();
        targetInstance.pending.delete(id);
        reject(err);
      }
    });
  }

  async request(method, params = {}, timeoutMs = 90000, signal = null) {
    if (signal?.aborted) {
      throw new Error(`MCP server '${this.id}' request '${method}' aborted`);
    }
    await this.ensureStarted();
    const activeInstance = this._instance;
    return await this._rawRequest(method, params, timeoutMs, signal, activeInstance);
  }

  async stop() {
    this.stopped = true;
    this.readyPromise = null;
    const inst = this._instance;
    const fallbackChild = inst ? null : this.child;
    await this._teardownInstance(inst, `MCP server '${this.id}' stopped`, true);
    this._cleanupInstancePending({ pending: this.pending }, `MCP server '${this.id}' stopped`);
    this.child = null;
    this.rl = null;
    if (!fallbackChild) return;
    try {
      fallbackChild.stdin?.end();
    } catch {}
    killProcessTree(fallbackChild);
    await new Promise((resolve) => {
      let settled = false;
      let waitTimer = null;
      const done = () => {
        if (settled) return;
        settled = true;
        if (waitTimer) clearTimeout(waitTimer);
        fallbackChild.removeListener("exit", done);
        resolve();
      };
      if (fallbackChild.exitCode !== null || fallbackChild.signalCode !== null) {
        resolve();
        return;
      }
      fallbackChild.once("exit", done);
      waitTimer = setTimeout(done, 1500);
    });
  }

  async stopForRestart() {
    await this.stop();
    this.stopped = false;
  }
}
