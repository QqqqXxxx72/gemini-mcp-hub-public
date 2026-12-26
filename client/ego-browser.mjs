// Optional built-in ego-browser engine adapter (EgoBrowserServer).
// Security model:
// - Zero idle footprint: discovery never spawns ego-browser or opens tabs.
// - Explicit local profile authorization: requires either profileMode="isolated" with an explicit
//   non-default profileId, OR explicit local personal_authorized + allowPersonalProfile + ack.
//   Never silently falls back to CLI default personal profile!
// - Fixed trusted program (client/ego-worker.mjs) with strict code/data separation via
//   authenticated 127.0.0.1 loopback IPC (shell: false, minimal env, StringDecoder UTF-8 safe).
// - Dual domain policy intersection: BOTH local ego allowlist/blocklist AND device domain policy
//   must allow every request. Live update_policy bypasses long-running queue; failure fails closed.
// - Trusted approval proof arrives ONLY via out-of-band requestOpts.approvalContext (never args).
//   Empty objects, forged args fields, replayed/stale/mismatched/old-Worker calls are rejected.

import { spawn } from "node:child_process";
import crypto from "node:crypto";
import net from "node:net";
import path from "node:path";
import { StringDecoder } from "node:string_decoder";
import { pathToFileURL } from "node:url";
import {
  DEFAULT_BLOCKED_DOMAINS,
  compileDomainPolicy,
  evaluateDomainPolicy,
  sanitizeDomainList,
} from "../shared/domain-policy.mjs";
import { redactSensitiveText, stripUrlQueryForDisplay as sanitizeUrlForDisplay } from "../shared/sensitive.mjs";
import { isEgoServerConfig } from "./ego-config.mjs";
import { buildAbortError } from "./mcp-util.mjs";
export { isEgoServerConfig };
import { recordConsumedApprovalId, verifyApprovalContextEnvelope } from "./local-authority.mjs";
import { killProcessTree } from "./proc-util.mjs";

const WORKER_SCRIPT_URL = pathToFileURL(path.resolve(import.meta.dirname, "ego-worker.mjs")).href;

const MAX_IPC_BUF_BYTES = 1024 * 1024;
const MAX_CLI_LOG_BYTES = 8 * 1024;
const DEFAULT_TOOL_TIMEOUT_MS = 30_000;
const WORKER_STARTUP_TIMEOUT_MS = 15_000;
const TASK_ID_RE = /^ego_[0-9a-f]{24}$/;
const EGO_SERVER_NAME_RE = /^[A-Za-z0-9._-]{1,64}$/;
const PROFILE_ID_RE = /^[A-Za-z0-9 _.-]{1,64}$/;
const CTRL_CHAR_RE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/;

export const PERSONAL_PROFILE_ACK_PHRASE = "I_AUTHORIZE_LOCAL_PERSONAL_PROFILE";

export const EGO_SENSITIVE_ARG_KEYS = new Set([
  "value",
  "text",
  "password",
  "passwd",
  "secret",
  "token",
  "cookie",
  "otp",
  "code",
]);

export const EGO_TOOL_SCHEMAS = [
  {
    name: "task_create",
    description:
      "Create an isolated managed ego-browser task space (single active task per device; assigns an unguessable task_id).",
    inputSchema: {
      type: "object",
      properties: {
        title: {
          type: "string",
          maxLength: 80,
          description: "Optional short task label (max 80 chars, never used as executable code).",
        },
        reason: {
          type: "string",
          maxLength: 300,
          description: "Short Chinese explanation of why this ego-browser task is being created.",
        },
      },
      required: ["reason"],
      additionalProperties: false,
    },
  },
  {
    name: "navigate",
    description:
      "Navigate the managed ego-browser page to an allowed http/https URL (enforces local + device domain allowlist and CDP Fetch interception).",
    inputSchema: {
      type: "object",
      properties: {
        task_id: { type: "string", description: "Host-assigned task_id returned by ego__task_create." },
        url: { type: "string", maxLength: 2048, description: "Target http:// or https:// URL." },
        timeout_ms: { type: "number", minimum: 1000, maximum: 30000, description: "Navigation timeout in ms (default 15000)." },
        reason: { type: "string", maxLength: 300, description: "Short Chinese explanation for approval review." },
      },
      required: ["task_id", "url", "reason"],
      additionalProperties: false,
    },
  },
  {
    name: "snapshot",
    description:
      "Capture a redacted, length-bounded semantic snapshot of the managed ego-browser page (never reads user tabs).",
    inputSchema: {
      type: "object",
      properties: {
        task_id: { type: "string", description: "Host-assigned task_id returned by ego__task_create." },
        scope: {
          type: "string",
          enum: ["viewport", "full_page"],
          description: "Snapshot scope: viewport (default) or full_page.",
        },
        max_chars: { type: "number", minimum: 500, maximum: 8000, description: "Max returned characters (default 4000, max 8000)." },
        reason: { type: "string", maxLength: 300, description: "Short Chinese explanation for approval review." },
      },
      required: ["task_id", "reason"],
      additionalProperties: false,
    },
  },
  {
    name: "click",
    description:
      "Click an element on the managed ego-browser page using a snapshot ref or supported selector (blocks disallowed navigations and popups).",
    inputSchema: {
      type: "object",
      properties: {
        task_id: { type: "string", description: "Host-assigned task_id returned by ego__task_create." },
        target: { type: "string", maxLength: 256, description: "Snapshot ref (@21 / ref=21) or selector (css=..., text=..., loc=...)." },
        timeout_ms: { type: "number", minimum: 500, maximum: 15000, description: "Click wait timeout in ms (default 5000)." },
        reason: { type: "string", maxLength: 300, description: "Short Chinese explanation for approval review." },
      },
      required: ["task_id", "target", "reason"],
      additionalProperties: false,
    },
  },
  {
    name: "fill",
    description:
      "Fill a form field on the managed ego-browser page. Form values are redacted from approvals, audit logs, and responses; do not use for login passwords (use ego__handoff instead).",
    inputSchema: {
      type: "object",
      properties: {
        task_id: { type: "string", description: "Host-assigned task_id returned by ego__task_create." },
        target: { type: "string", maxLength: 256, description: "Snapshot ref (@21 / ref=21) or selector." },
        value: { type: "string", maxLength: 2000, description: "Text value to fill (redacted from logs/approvals)." },
        clear_first: { type: "boolean", description: "Whether to clear existing value before filling (default true)." },
        timeout_ms: { type: "number", minimum: 500, maximum: 15000, description: "Fill wait timeout in ms (default 5000)." },
        reason: { type: "string", maxLength: 300, description: "Short Chinese explanation for approval review." },
      },
      required: ["task_id", "target", "value", "reason"],
      additionalProperties: false,
    },
  },
  {
    name: "handoff",
    description:
      "Hand control of the managed ego-browser task space to the human user (for login, CAPTCHA, 2FA, or manual confirmation). Revokes page guards, invalidates pending actions, and stops automation.",
    inputSchema: {
      type: "object",
      properties: {
        task_id: { type: "string", description: "Host-assigned task_id returned by ego__task_create." },
        instruction: { type: "string", maxLength: 300, description: "Optional human-readable instruction for what the user should do." },
        reason: { type: "string", maxLength: 300, description: "Short Chinese explanation for handing control to user." },
      },
      required: ["task_id", "reason"],
      additionalProperties: false,
    },
  },
  {
    name: "resume",
    description:
      "Resume a previously handed-off ego-browser task ONLY after fresh human approval AND confirmed user handback in ego-browser.",
    inputSchema: {
      type: "object",
      properties: {
        task_id: { type: "string", description: "Host-assigned task_id returned by ego__task_create." },
        reason: { type: "string", maxLength: 300, description: "Short Chinese explanation for resuming the task." },
      },
      required: ["task_id", "reason"],
      additionalProperties: false,
    },
  },
  {
    name: "task_finish",
    description:
      "Finish the managed ego-browser task via finish({ keep: [] }), closing ONLY agent-created pages when under agent control. Preserves state if user controls the space.",
    inputSchema: {
      type: "object",
      properties: {
        task_id: { type: "string", description: "Host-assigned task_id returned by ego__task_create." },
        reason: { type: "string", maxLength: 300, description: "Short Chinese explanation for finishing the task." },
      },
      required: ["task_id", "reason"],
      additionalProperties: false,
    },
  },
];

const SCHEMA_BY_NAME = new Map(EGO_TOOL_SCHEMAS.map((t) => [t.name, t]));

export function validateLocalProfileAuthorization(cfg = {}) {
  const mode = typeof cfg.profileMode === "string" ? cfg.profileMode.trim() : "";
  const rawProfileId = typeof cfg.profileId === "string" ? cfg.profileId.trim() : "";

  if (mode === "isolated") {
    if (!rawProfileId || !PROFILE_ID_RE.test(rawProfileId)) {
      return {
        ok: false,
        error:
          "ego-browser requires an explicit non-default profileId in local servers.json when profileMode='isolated' (refusing to fall back to CLI default personal profile).",
      };
    }
    return {
      ok: true,
      profileMode: "isolated",
      profileId: rawProfileId,
      allowPersonalProfile: false,
    };
  }

  if (mode === "personal_authorized") {
    if (cfg.allowPersonalProfile !== true || cfg.personalProfileAck !== PERSONAL_PROFILE_ACK_PHRASE) {
      return {
        ok: false,
        error:
          `ego-browser profileMode='personal_authorized' requires both allowPersonalProfile=true and personalProfileAck='${PERSONAL_PROFILE_ACK_PHRASE}' in local servers.json.`,
      };
    }
    const effectiveStrict = typeof cfg.strictAllowlist === "boolean" ? cfg.strictAllowlist : true;
    const effectiveAllowed = sanitizeDomainList(cfg.allowedDomains);
    if (!effectiveStrict || effectiveAllowed.length === 0) {
      return {
        ok: false,
        error:
          "ego-browser profileMode='personal_authorized' requires strictAllowlist=true and a non-empty allowedDomains list in local servers.json.",
      };
    }
    if (rawProfileId && !PROFILE_ID_RE.test(rawProfileId)) {
      return {
        ok: false,
        error: `Invalid profileId '${rawProfileId}' in local servers.json.`,
      };
    }
    return {
      ok: true,
      profileMode: "personal_authorized",
      profileId: rawProfileId,
      allowPersonalProfile: true,
    };
  }

  return {
    ok: false,
    error:
      "ego-browser refuses to start without explicit local profile authorization in servers.json: set profileMode='isolated' with a dedicated non-default profileId, OR profileMode='personal_authorized' with allowPersonalProfile=true and personalProfileAck.",
  };
}

function stripEgoStatusTrailer(text) {
  return String(text || "")
    .replace(/^\[\d+\s+"[^"]*"\s+(?:ready|finished|user_control|closed)[^\n]*\]\s*$/gm, "")
    .trim();
}

function buildMinimalChildEnv() {
  const env = {};
  const allowKeys =
    process.platform === "win32"
      ? [
          "PATH",
          "Path",
          "PATHEXT",
          "SYSTEMROOT",
          "SystemRoot",
          "COMSPEC",
          "ComSpec",
          "WINDIR",
          "TEMP",
          "TMP",
          "USERPROFILE",
          "LOCALAPPDATA",
          "APPDATA",
          "HOMEDRIVE",
          "HOMEPATH",
        ]
      : ["PATH", "HOME", "TMPDIR", "USER", "LANG", "LC_ALL", "XDG_RUNTIME_DIR", "XDG_DATA_HOME", "DISPLAY"];
  for (const k of allowKeys) {
    if (process.env[k] !== undefined) {
      env[k] = process.env[k];
    }
  }
  return env;
}

function validateStrictToolArgs(toolName, rawArgs) {
  const schema = SCHEMA_BY_NAME.get(toolName);
  if (!schema) {
    throw new Error(`Unknown ego tool '${toolName}'.`);
  }
  if (!rawArgs || typeof rawArgs !== "object" || Array.isArray(rawArgs)) {
    throw new Error(`Invalid arguments for '${toolName}': expected object.`);
  }
  const props = schema.inputSchema.properties || {};
  const allowedKeys = new Set(Object.keys(props));
  const clean = {};

  for (const [k, v] of Object.entries(rawArgs)) {
    // Strictly reject ALL unknown or reserved keys (including forged __approvalContext / confirmed / cdp / js / profileId).
    if (!allowedKeys.has(k)) {
      throw new Error(`Rejected unknown or forbidden parameter '${k}' for '${toolName}'.`);
    }
    const spec = props[k];
    if (spec.type === "string") {
      if (typeof v !== "string") {
        throw new Error(`Parameter '${k}' must be a string.`);
      }
      if (k !== "value" && CTRL_CHAR_RE.test(v)) {
        throw new Error(`Parameter '${k}' contains forbidden control characters.`);
      }
      if (spec.maxLength && v.length > spec.maxLength) {
        throw new Error(`Parameter '${k}' exceeds maximum length (${spec.maxLength}).`);
      }
      if (Array.isArray(spec.enum) && !spec.enum.includes(v)) {
        throw new Error(`Parameter '${k}' must be one of: ${spec.enum.join(", ")}.`);
      }
      clean[k] = v;
    } else if (spec.type === "number") {
      const n = Number(v);
      if (!Number.isFinite(n)) {
        throw new Error(`Parameter '${k}' must be a finite number.`);
      }
      if (spec.minimum !== undefined && n < spec.minimum) {
        throw new Error(`Parameter '${k}' must be >= ${spec.minimum}.`);
      }
      if (spec.maximum !== undefined && n > spec.maximum) {
        throw new Error(`Parameter '${k}' must be <= ${spec.maximum}.`);
      }
      clean[k] = Math.round(n);
    } else if (spec.type === "boolean") {
      if (typeof v !== "boolean") {
        throw new Error(`Parameter '${k}' must be a boolean.`);
      }
      clean[k] = v;
    }
  }

  for (const reqKey of schema.inputSchema.required || []) {
    if (clean[reqKey] === undefined) {
      throw new Error(`Missing required parameter '${reqKey}' for '${toolName}'.`);
    }
  }

  if (clean.task_id !== undefined && !TASK_ID_RE.test(clean.task_id)) {
    throw new Error("Invalid task_id handle.");
  }
  if (clean.target !== undefined) {
    const t = clean.target.trim();
    if (!t) throw new Error("Parameter 'target' must not be empty.");
    if (/\r|\n/.test(t)) throw new Error("Parameter 'target' must not contain newlines.");
    clean.target = t;
  }
  if (clean.url !== undefined) {
    const u = clean.url.trim();
    if (!u) throw new Error("Parameter 'url' must not be empty.");
    let parsed;
    try {
      parsed = new URL(u);
    } catch {
      throw new Error("Parameter 'url' is not a valid URL.");
    }
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      throw new Error(`Unsupported URL protocol '${parsed.protocol}'; only http:// and https:// are allowed.`);
    }
    clean.url = parsed.href;
  }
  if (clean.reason !== undefined && !clean.reason.trim()) {
    throw new Error("Parameter 'reason' must not be empty.");
  }
  return clean;
}

export class EgoBrowserServer {
  constructor(id, cfg = {}, opts = {}) {
    this.id = id;
    this.cfg = cfg || {};
    this.opts = opts || {};
    this.stopped = false;
    this.tools = EGO_TOOL_SCHEMAS;

    // Validate local profile authorization strictly on initialization (never fall back silently to CLI default).
    this._profileAuth = validateLocalProfileAuthorization(cfg);

    // Trusted local-only CLI settings (never overridable from remote tool args or Web Console)
    this.cliCommand = typeof cfg.cliCommand === "string" && cfg.cliCommand.trim() ? cfg.cliCommand.trim() : "ego-browser";
    this.cliPrefixArgs = Array.isArray(cfg.cliPrefixArgs) ? cfg.cliPrefixArgs.map(String) : [];
    this.egoServerName =
      typeof cfg.egoServerName === "string" && EGO_SERVER_NAME_RE.test(cfg.egoServerName.trim())
        ? cfg.egoServerName.trim()
        : "";
    this.requireApprovalProof = Boolean(cfg.requireApprovalProof);
    this.idleTimeoutMs = Math.max(30_000, Math.min(Number(cfg.idleTimeoutSec || 600) * 1000, 3600_000));

    // Dual policy state: localPolicy is immutable from device policy updates; both must allow!
    const localBlocked = Array.isArray(cfg.blockedDomains)
      ? sanitizeDomainList(cfg.blockedDomains)
      : [...DEFAULT_BLOCKED_DOMAINS];
    const localAllowed = sanitizeDomainList(cfg.allowedDomains);
    const localStrict = typeof cfg.strictAllowlist === "boolean" ? cfg.strictAllowlist : true;
    this._localPolicy = {
      blockedDomains: localBlocked,
      allowedDomains: localAllowed,
      strictAllowlist: localStrict,
    };
    this._compiledLocalPolicy = compileDomainPolicy(this._localPolicy);
    this._devicePolicy = null;
    this._compiledDevicePolicy = null;

    // Runtime worker & IPC bridge state
    this._ipcServer = null;
    this._ipcSocket = null;
    this._ipcPort = 0;
    this._ipcToken = "";
    this._workerProc = null;
    this._pendingIpc = new Map();
    this._nextReqId = 1;
    this._lastCliStderr = "";
    this._idleTimer = null;

    // Single active task state machine & serial queue
    this._task = null; // { taskId, spaceId, spaceName, status, handedOffAt, handoffSeq }
    this._generation = 0;
    this._taskQueue = Promise.resolve();
    this._consumedApprovalIds = new Map();
    this.maxConsumedApprovalIds =
      Number.isInteger(cfg.maxConsumedApprovalIds) && cfg.maxConsumedApprovalIds > 0
        ? cfg.maxConsumedApprovalIds
        : undefined;
    this._spawnCount = 0;
  }

  ensureStarted() {
    if (this.stopped) return Promise.reject(new Error(`Ego browser engine '${this.id}' is stopped`));
    if (!this._profileAuth.ok) {
      return Promise.reject(new Error(this._profileAuth.error));
    }
    // Zero idle footprint: never spawn ego-browser or open tabs during discovery.
    return Promise.resolve(this.tools);
  }

  getSpawnCount() {
    return this._spawnCount;
  }

  getLocalDomainPolicy() {
    return {
      blockedDomains: [...this._localPolicy.blockedDomains],
      allowedDomains: [...this._localPolicy.allowedDomains],
      strictAllowlist: Boolean(this._localPolicy.strictAllowlist),
    };
  }

  evaluateEffectiveDomainPolicy(rawUrl) {
    const localV = evaluateDomainPolicy(rawUrl, this._compiledLocalPolicy);
    if (!localV.allowed) {
      return { allowed: false, reason: `Error: Blocked by local ego domain policy (${localV.reason || "denied"}).` };
    }
    if (this._compiledDevicePolicy) {
      const devV = evaluateDomainPolicy(rawUrl, this._compiledDevicePolicy);
      if (!devV.allowed) {
        return { allowed: false, reason: `Error: Blocked by device domain policy (${devV.reason || "denied"}).` };
      }
    }
    return { allowed: true };
  }

  applyDeviceDomainPolicy(policy) {
    if (!policy || typeof policy !== "object") {
      this._devicePolicy = null;
      this._compiledDevicePolicy = null;
    } else {
      this._devicePolicy = {
        blockedDomains: sanitizeDomainList(policy.blockedDomains),
        allowedDomains: sanitizeDomainList(policy.allowedDomains),
        strictAllowlist: Boolean(policy.strictAllowlist),
      };
      this._compiledDevicePolicy = compileDomainPolicy(this._devicePolicy);
    }
    // Policy change invalidates queued operations so stale pending actions cannot run under old assumptions.
    this._generation++;
    if (this._ipcSocket && !this._ipcSocket.destroyed) {
      this._sendWorkerRequest(
        "update_policy",
        {
          localPolicy: this._localPolicy,
          devicePolicy: this._devicePolicy,
        },
        3000,
        null,
        { isControlPlane: true }
      ).catch(() => {
        // Fail closed: NEVER continue running an active worker with stale domain policy!
        this._generation++;
        if (this._task && this._task.status === "active") {
          this._task.status = "policy_desync";
        }
        void this._teardownWorker({ graceful: false });
      });
    }
  }

  // Alias for compatibility with McpHub hot-reload hook
  applyDomainPolicy(policy) {
    this.applyDeviceDomainPolicy(policy);
  }

  _bumpIdleTimer() {
    if (this._idleTimer) clearTimeout(this._idleTimer);
    this._idleTimer = setTimeout(() => {
      this._idleTimer = null;
      if (this._task && this._task.status === "handed_off") {
        return;
      }
      this._teardownWorker({ graceful: true }).catch(() => {});
    }, this.idleTimeoutMs);
    this._idleTimer.unref?.();
  }

  _buildBootstrapScript() {
    const initObj = {
      port: this._ipcPort,
      token: this._ipcToken,
      initialPolicy: {
        localPolicy: this._localPolicy,
        devicePolicy: this._devicePolicy,
      },
    };
    // Fixed static trusted bootstrap — ZERO model input ever enters this script.
    return `const { startEgoWorker } = await import(${JSON.stringify(WORKER_SCRIPT_URL)});\nawait startEgoWorker(${JSON.stringify(initObj)});\n`;
  }

  async _ensureWorkerReady(signal = null) {
    if (this.stopped) throw new Error(`Ego browser engine '${this.id}' is stopped.`);
    if (!this._profileAuth.ok) throw new Error(this._profileAuth.error);
    if (signal?.aborted) throw buildAbortError(signal);
    if (this._ipcSocket && !this._ipcSocket.destroyed && this._workerProc && this._workerProc.exitCode === null) {
      return;
    }

    await this._teardownWorker({ graceful: false });

    const token = crypto.randomBytes(32).toString("hex");
    this._ipcToken = token;
    this._lastCliStderr = "";

    let resolveAuth;
    let rejectAuth;
    let authSettled = false;
    const authPromise = new Promise((res, rej) => {
      resolveAuth = (v) => {
        if (authSettled) return;
        authSettled = true;
        res(v);
      };
      rejectAuth = (e) => {
        if (authSettled) return;
        authSettled = true;
        rej(e);
      };
    });

    const server = net.createServer((socket) => {
      if (this._ipcSocket) {
        socket.destroy();
        return;
      }
      let authed = false;
      let localBuf = "";
      const decoder = new StringDecoder("utf8");

      socket.on("data", (chunk) => {
        localBuf += decoder.write(chunk);
        if (Buffer.byteLength(localBuf, "utf-8") > MAX_IPC_BUF_BYTES) {
          socket.destroy();
          return;
        }
        let nl;
        while ((nl = localBuf.indexOf("\n")) >= 0) {
          const line = localBuf.slice(0, nl).trim();
          localBuf = localBuf.slice(nl + 1);
          if (!line) continue;
          let msg;
          try {
            msg = JSON.parse(line);
          } catch {
            continue;
          }
          if (!authed) {
            if (msg && msg.type === "auth" && typeof msg.token === "string") {
              const a = Buffer.from(msg.token, "utf-8");
              const b = Buffer.from(token, "utf-8");
              if (a.length === b.length && crypto.timingSafeEqual(a, b)) {
                authed = true;
                this._ipcSocket = socket;
                socket.write(`${JSON.stringify({ type: "auth_ok" })}\n`, "utf-8");
                resolveAuth();
                continue;
              }
            }
            socket.destroy();
            rejectAuth(new Error("ego-browser worker IPC authentication failed."));
            return;
          }
          if (msg && msg.type === "res" && msg.id) {
            const pending = this._pendingIpc.get(String(msg.id));
            if (pending) {
              this._pendingIpc.delete(String(msg.id));
              clearTimeout(pending.timer);
              if (msg.ok) pending.resolve(msg.data);
              else pending.reject(new Error(msg.error || "ego-browser worker action failed."));
            }
          }
        }
      });

      socket.on("close", () => {
        decoder.end();
        if (this._ipcSocket === socket) {
          this._ipcSocket = null;
        }
        this._generation++;
        this._failAllPendingIpc("ego-browser worker IPC disconnected.");
        if (this._task && this._task.status === "active") {
          this._task.status = "disconnected";
        }
      });

      socket.on("error", () => {});
    });

    await new Promise((resolve, reject) => {
      server.once("error", reject);
      server.listen(0, "127.0.0.1", () => {
        server.removeListener("error", reject);
        resolve();
      });
    });

    const addr = server.address();
    this._ipcPort = addr && typeof addr === "object" ? addr.port : 0;
    this._ipcServer = server;

    const cliArgs = [...this.cliPrefixArgs];
    if (this.egoServerName) {
      cliArgs.push(`--ego-server-name=${this.egoServerName}`);
    }
    cliArgs.push("nodejs");

    this._spawnCount++;
    let proc;
    try {
      proc = spawn(this.cliCommand, cliArgs, {
        shell: false,
        env: buildMinimalChildEnv(),
        stdio: ["pipe", "pipe", "pipe"],
        windowsHide: true,
      });
    } catch (err) {
      await this._teardownWorker({ graceful: false });
      const msg =
        err?.code === "ENOENT"
          ? `ego-browser CLI ('${this.cliCommand}') is not installed or not found in PATH.`
          : `Failed to spawn ego-browser CLI: ${redactSensitiveText(err?.message || String(err))}`;
      throw new Error(msg);
    }

    this._workerProc = proc;
    const outDecoder = new StringDecoder("utf8");
    const errDecoder = new StringDecoder("utf8");
    const captureBoundedLog = (dec, chunk) => {
      if (this._lastCliStderr.length >= MAX_CLI_LOG_BYTES) return;
      const clean = stripEgoStatusTrailer(redactSensitiveText(dec.write(chunk)));
      if (clean) {
        this._lastCliStderr = `${this._lastCliStderr}${clean}\n`.slice(0, MAX_CLI_LOG_BYTES);
      }
    };
    proc.stdout?.on("data", (c) => captureBoundedLog(outDecoder, c));
    proc.stderr?.on("data", (c) => captureBoundedLog(errDecoder, c));

    proc.on("error", (err) => {
      const msg =
        err?.code === "ENOENT"
          ? `ego-browser CLI ('${this.cliCommand}') is not installed or not found in PATH.`
          : `ego-browser process error: ${redactSensitiveText(err?.message || String(err))}`;
      this._generation++;
      rejectAuth(new Error(msg));
      this._failAllPendingIpc(msg);
      if (this._task && this._task.status === "active") {
        this._task.status = "disconnected";
      }
    });

    proc.on("close", (code) => {
      outDecoder.end();
      errDecoder.end();
      if (this._workerProc === proc) {
        this._workerProc = null;
      }
      const detail = this._lastCliStderr.trim().slice(0, 300);
      const msg = detail
        ? `ego-browser CLI exited (code=${code ?? "null"}): ${detail}`
        : `ego-browser CLI exited unexpectedly (code=${code ?? "null"}).`;
      this._generation++;
      rejectAuth(new Error(msg));
      this._failAllPendingIpc(msg);
      if (this._task && this._task.status === "active") {
        this._task.status = "disconnected";
      }
    });

    const bootstrap = this._buildBootstrapScript();
    try {
      proc.stdin.end(bootstrap, "utf-8");
    } catch (err) {
      await this._teardownWorker({ graceful: false });
      throw new Error(`Failed writing bootstrap to ego-browser CLI: ${redactSensitiveText(err?.message || String(err))}`);
    }

    let startTimer = null;
    const onAbort = () => rejectAuth(buildAbortError(signal));
    if (signal) signal.addEventListener("abort", onAbort, { once: true });
    try {
      await Promise.race([
        authPromise,
        new Promise((_, rej) => {
          startTimer = setTimeout(
            () => rej(new Error("Timed out waiting for ego-browser worker to connect.")),
            WORKER_STARTUP_TIMEOUT_MS
          );
          startTimer.unref?.();
        }),
      ]);
    } catch (err) {
      await this._teardownWorker({ graceful: false });
      throw err;
    } finally {
      if (startTimer) clearTimeout(startTimer);
      if (signal) signal.removeEventListener("abort", onAbort);
    }
  }

  _failAllPendingIpc(reason) {
    const err = new Error(redactSensitiveText(reason));
    for (const [id, pending] of this._pendingIpc.entries()) {
      clearTimeout(pending.timer);
      this._pendingIpc.delete(id);
      pending.reject(err);
    }
  }

  _sendWorkerRequest(op, payload, timeoutMs = DEFAULT_TOOL_TIMEOUT_MS, signal = null, opts = {}) {
    if (signal?.aborted) return Promise.reject(buildAbortError(signal));
    if (!this._ipcSocket || this._ipcSocket.destroyed) {
      return Promise.reject(new Error("ego-browser worker is not connected."));
    }
    const id = `r${this._nextReqId++}`;
    const isControlPlane = Boolean(opts.isControlPlane);
    return new Promise((resolve, reject) => {
      let settled = false;
      const done = (ok, val) => {
        if (settled) return;
        settled = true;
        this._pendingIpc.delete(id);
        clearTimeout(timer);
        if (signal) signal.removeEventListener("abort", onAbort);
        if (ok) resolve(val);
        else reject(val);
      };

      const onAbort = () => {
        this._generation++;
        if (this._task && this._task.status === "active") {
          this._task.status = "interrupted";
        }
        void this._teardownWorker({ graceful: false });
        done(false, buildAbortError(signal, "Cancelled"));
      };

      const timer = setTimeout(() => {
        if (!isControlPlane) {
          this._generation++;
          if (this._task && this._task.status === "active") {
            this._task.status = "interrupted";
          }
          void this._teardownWorker({ graceful: false });
        }
        done(false, new Error(`ego-browser operation '${op}' timed out after ${Math.round(timeoutMs / 1000)}s.`));
      }, Math.max(500, Number(timeoutMs || DEFAULT_TOOL_TIMEOUT_MS)));
      timer.unref?.();

      if (signal) signal.addEventListener("abort", onAbort, { once: true });

      this._pendingIpc.set(id, {
        resolve: (v) => done(true, v),
        reject: (e) => done(false, e),
        timer,
      });

      try {
        this._ipcSocket.write(`${JSON.stringify({ type: "req", id, op, payload })}\n`, "utf-8");
      } catch (err) {
        done(false, err);
      }
    });
  }

  async _teardownWorker({ graceful = false } = {}) {
    if (this._idleTimer) {
      clearTimeout(this._idleTimer);
      this._idleTimer = null;
    }
    if (graceful && this._ipcSocket && !this._ipcSocket.destroyed) {
      await this._sendWorkerRequest("shutdown", {}, 4000, null, { isControlPlane: true }).catch(() => {});
    }
    this._failAllPendingIpc("ego-browser worker stopped.");
    const sock = this._ipcSocket;
    this._ipcSocket = null;
    if (sock) {
      try {
        sock.destroy();
      } catch {}
    }
    const srv = this._ipcServer;
    this._ipcServer = null;
    if (srv) {
      try {
        srv.close();
      } catch {}
    }
    const proc = this._workerProc;
    this._workerProc = null;
    if (proc && proc.exitCode === null && !proc.killed) {
      try {
        killProcessTree(proc);
      } catch {
        try {
          proc.kill();
        } catch {}
      }
    }
  }

  _recordFilledValue(val) {
    if (!this._task || typeof val !== "string") return;
    if (!this._task.filledValues) this._task.filledValues = new Set();
    const candidates = [val, val.trim()].filter((s) => s.length >= 3);
    for (const s of candidates) {
      if (this._task.filledValues.size >= 64) {
        const first = this._task.filledValues.values().next().value;
        if (first) this._task.filledValues.delete(first);
      }
      this._task.filledValues.add(s);
    }
  }

  _recordUrlQuerySecrets(rawUrl) {
    if (!this._task || typeof rawUrl !== "string") return;
    if (!this._task.urlSecrets) this._task.urlSecrets = new Set();
    try {
      const u = new URL(rawUrl);
      const addSecret = (raw) => {
        const s = String(raw || "").trim();
        if (s.length < 4) return;
        if (this._task.urlSecrets.size >= 64) {
          const first = this._task.urlSecrets.values().next().value;
          if (first) this._task.urlSecrets.delete(first);
        }
        this._task.urlSecrets.add(s);
      };
      for (const [, v] of u.searchParams.entries()) {
        addSecret(v);
        try {
          const dec = decodeURIComponent(v);
          if (dec !== v) addSecret(dec);
        } catch {}
      }
      if (u.search && u.search.length > 5) {
        addSecret(u.search.slice(1));
      }
      if (u.hash && u.hash.length > 5) {
        addSecret(u.hash.slice(1));
      }
    } catch {}
  }

  _scrubTaskSecrets(text) {
    let out = redactSensitiveText(stripEgoStatusTrailer(text || ""));
    if (!out || !this._task) return out;
    if (this._task.filledValues && this._task.filledValues.size > 0) {
      // Replace longest values first so partial substrings cannot mask longer matches.
      const vals = [...this._task.filledValues].sort((a, b) => b.length - a.length);
      for (const v of vals) {
        if (v && out.includes(v)) {
          out = out.split(v).join("[REDACTED_FORM_VALUE]");
        }
      }
    }
    if (this._task.urlSecrets && this._task.urlSecrets.size > 0) {
      const secs = [...this._task.urlSecrets].sort((a, b) => b.length - a.length);
      for (const s of secs) {
        if (s && out.includes(s)) {
          out = out.split(s).join("[REDACTED_URL_PARAM]");
        }
      }
    }
    return out;
  }

  _buildTaskStateMeta(override = null) {
    const src = override || this._task;
    if (!src) return null;
    return {
      taskId: src.taskId,
      epoch: Number(src.epoch || 0),
      status: src.status,
      handoffSeq: Number(src.handoffSeq || 0),
    };
  }

  _verifyApprovalProofIfRequired(toolName, cleanArgs, approvalCtx, exposedToolName = "", receivedAtMonoMs = null) {
    const allowedToolNames = new Set([toolName, ...(exposedToolName ? [exposedToolName] : [])]);
    const proof = verifyApprovalContextEnvelope({
      approvalCtx,
      expectedToolName: exposedToolName || toolName,
      allowedToolNames,
      expectedServerId: this.id,
      expectedEngine: "ego",
      consumedApprovalIds: this._consumedApprovalIds,
      receivedAtMonoMs,
      ...(this.maxConsumedApprovalIds !== undefined ? { maxConsumedIds: this.maxConsumedApprovalIds } : {}),
      requireProof: this.requireApprovalProof,
      requireEngine: true,
      requireIssuedTtlMs: true,
      consume: false,
    });
    if (!proof.ok) {
      throw new Error(proof.error);
    }
    if (proof.skipped) {
      return;
    }
    const aid = proof.approvalId;

    // Strict task_id binding for all non-create tools
    if (toolName !== "task_create") {
      const proofTaskId = typeof approvalCtx.taskId === "string" ? approvalCtx.taskId.trim() : "";
      if (!proofTaskId || proofTaskId !== cleanArgs.task_id) {
        throw new Error(`Approval '${aid}' must be bound to task_id '${cleanArgs.task_id}'.`);
      }
    }

    // Clock-skew-independent monotonic task epoch binding: prevents pre-handoff queued requests
    // from ever executing after handoff or after a subsequent resume!
    if (toolName !== "task_create" && this._task && this._task.taskId === cleanArgs.task_id) {
      const hasEpoch = approvalCtx.requestedEpoch !== undefined && approvalCtx.requestedEpoch !== null;
      if (this.requireApprovalProof && !hasEpoch) {
        throw new Error(`Approval '${aid}' missing required requestedEpoch for task '${cleanArgs.task_id}'.`);
      }
      if (hasEpoch) {
        const reqEpoch = Number(approvalCtx.requestedEpoch);
        if (!Number.isInteger(reqEpoch) || reqEpoch !== Number(this._task.epoch)) {
          throw new Error(
            `Approval '${aid}' was requested in stale task epoch ${reqEpoch} (current epoch=${this._task.epoch}); pre-handoff or outdated requests cannot execute.`
          );
        }
      }
      if (toolName === "resume") {
        if (this._task.status !== "handed_off") {
          throw new Error(`Task '${cleanArgs.task_id}' is not in handed_off state for resume.`);
        }
        if (
          approvalCtx.requestedHandoffSeq !== undefined &&
          Number(approvalCtx.requestedHandoffSeq) !== Number(this._task.handoffSeq)
        ) {
          throw new Error(`Approval '${aid}' handoff generation mismatch.`);
        }
        if (
          approvalCtx.handoffSeq !== undefined &&
          Number(approvalCtx.handoffSeq) !== Number(this._task.handoffSeq)
        ) {
          throw new Error(`Approval '${aid}' handoff generation mismatch.`);
        }
      }
    }

    const rec = recordConsumedApprovalId(this._consumedApprovalIds, aid, proof.expiresAtMonoMs, {
      ...(this.maxConsumedApprovalIds !== undefined ? { maxSize: this.maxConsumedApprovalIds } : {}),
    });
    if (!rec.ok) {
      throw new Error(rec.error);
    }
  }

  _assertTaskOwned(taskId, allowedStatuses) {
    if (!this._task || this._task.taskId !== taskId) {
      throw new Error(`Unknown or inactive ego task_id '${taskId}'.`);
    }
    if (!allowedStatuses.includes(this._task.status)) {
      throw new Error(
        `Task '${taskId}' is in state '${this._task.status}'; allowed states for this action: ${allowedStatuses.join(", ")}.`
      );
    }
    return this._task;
  }

  async _executeToolSerialized(toolName, rawArgs, timeoutMs, signal, enqueuedGen, requestOpts = {}, receivedAtMonoMs = null) {
    if (signal?.aborted) throw buildAbortError(signal);
    if (this.stopped) throw new Error(`Ego browser engine '${this.id}' is stopped.`);
    if (!this._profileAuth.ok) throw new Error(this._profileAuth.error);
    if (enqueuedGen !== this._generation) {
      throw new Error("Queued ego-browser operation was invalidated by handoff, cancellation, policy update, or reload.");
    }

    const clean = validateStrictToolArgs(toolName, rawArgs);
    const approvalCtx = requestOpts && typeof requestOpts === "object" ? requestOpts.approvalContext : undefined;
    const exposedToolName =
      requestOpts && typeof requestOpts.exposedToolName === "string" ? requestOpts.exposedToolName : "";
    this._verifyApprovalProofIfRequired(toolName, clean, approvalCtx, exposedToolName, receivedAtMonoMs);

    // Pre-flight dual domain check before touching CLI or worker
    if (toolName === "navigate") {
      const v = this.evaluateEffectiveDomainPolicy(clean.url);
      if (!v.allowed) {
        throw new Error(v.reason);
      }
    }

    if (toolName === "task_create") {
      if (this._task && (this._task.status === "active" || this._task.status === "handed_off")) {
        throw new Error(
          `An ego-browser task is already active (${this._task.taskId}, status=${this._task.status}). Finish it first (single active task per device).`
        );
      }
      await this._ensureWorkerReady(signal);
      this._bumpIdleTimer();
      const taskId = `ego_${crypto.randomBytes(12).toString("hex")}`;
      const spaceName = `gmh-ego-${crypto.randomBytes(6).toString("hex")}`;
      const created = await this._sendWorkerRequest(
        "task_create",
        {
          spaceName,
          profileMode: this._profileAuth.profileMode,
          profileId: this._profileAuth.profileId,
          allowPersonalProfile: this._profileAuth.allowPersonalProfile,
        },
        timeoutMs,
        signal
      );
      this._task = {
        taskId,
        spaceId: created.spaceId,
        spaceName: created.spaceName || spaceName,
        status: "active",
        epoch: 1,
        handedOffAt: 0,
        handoffSeq: 0,
        filledValues: new Set(),
        urlSecrets: new Set(),
      };
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify(
              {
                task_id: taskId,
                status: "active",
                epoch: 1,
                page: created.pageLabel || "p1",
                profile_mode: this._profileAuth.profileMode,
                scope: "device-single-task",
                note: "Use this task_id for subsequent ego__* calls. Call ego__handoff for login/CAPTCHA/2FA and ego__task_finish when done.",
              },
              null,
              2
            ),
          },
        ],
        isError: false,
        meta: { egoTaskState: this._buildTaskStateMeta() },
      };
    }

    if (toolName === "handoff") {
      const task = this._assertTaskOwned(clean.task_id, ["active", "handed_off"]);
      this._generation++;
      if (task.status === "handed_off") {
        return {
          content: [
            {
              type: "text",
              text: JSON.stringify(
                {
                  task_id: task.taskId,
                  status: "handed_off",
                  epoch: task.epoch,
                  handoff_seq: task.handoffSeq,
                  message: "Task is already under human user control.",
                },
                null,
                2
              ),
            },
          ],
          isError: false,
          meta: { egoTaskState: this._buildTaskStateMeta() },
        };
      }
      try {
        const res = await this._sendWorkerRequest("handoff", {}, timeoutMs, signal);
        task.status = "handed_off";
        task.handedOffAt = Date.now();
        task.handoffSeq += 1;
        task.epoch += 1;
        return {
          content: [
            {
              type: "text",
              text: JSON.stringify(
                {
                  task_id: task.taskId,
                  status: res.status || "handed_off",
                  epoch: task.epoch,
                  handoff_seq: task.handoffSeq,
                  instruction: this._scrubTaskSecrets(clean.instruction || ""),
                  message:
                    "Control handed off to human user. Automation stopped. Wait for user to complete manual step, hand back control in ego-browser, and approve ego__resume.",
                },
                null,
                2
              ),
            },
          ],
          isError: false,
          meta: { egoTaskState: this._buildTaskStateMeta() },
        };
      } catch (err) {
        // Fail closed on handoff failure: never remain active without confirmed guard state.
        task.status = "broken";
        task.epoch += 1;
        throw err;
      }
    }

    if (toolName === "resume") {
      const task = this._assertTaskOwned(clean.task_id, ["handed_off"]);
      const res = await this._sendWorkerRequest("resume", {}, timeoutMs, signal);
      task.status = "active";
      task.epoch += 1;
      this._bumpIdleTimer();
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify(
              {
                task_id: task.taskId,
                status: "active",
                epoch: task.epoch,
                url: res.url || "",
                url_allowed: Boolean(res.urlAllowedByPolicy),
                ...(res.policyWarning ? { warning: res.policyWarning } : {}),
              },
              null,
              2
            ),
          },
        ],
        isError: false,
        meta: { egoTaskState: this._buildTaskStateMeta() },
      };
    }

    if (toolName === "task_finish") {
      const task = this._assertTaskOwned(clean.task_id, ["active", "compromised_popup"]);
      this._generation++;
      const res = await this._sendWorkerRequest("task_finish", {}, timeoutMs, signal);
      const finishedMeta = this._buildTaskStateMeta({
        taskId: task.taskId,
        epoch: task.epoch + 1,
        status: "finished",
        handoffSeq: task.handoffSeq,
      });
      task.status = "finished";
      this._task = null;
      await this._teardownWorker({ graceful: true }).catch(() => {});
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify(
              {
                task_id: clean.task_id,
                status: "finished",
                cleaned_agent_pages: Boolean(res.cleaned),
                ...(res.note ? { note: res.note } : {}),
              },
              null,
              2
            ),
          },
        ],
        isError: false,
        meta: { egoTaskState: finishedMeta },
      };
    }

    // Active-only page actions: navigate, snapshot, click, fill
    const task = this._assertTaskOwned(clean.task_id, ["active"]);
    this._bumpIdleTimer();
    if (toolName === "navigate") {
      this._recordUrlQuerySecrets(clean.url);
    } else if (toolName === "fill") {
      this._recordFilledValue(clean.value);
    }
    const res = await this._sendWorkerRequest(toolName, clean, timeoutMs, signal);

    if (toolName === "fill") {
      // Never echo raw filled value in MCP response!
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify(
              {
                task_id: task.taskId,
                filled: true,
                target: clean.target,
                value: `[REDACTED_VALUE len=${clean.value.length}]`,
                url: res.url || "",
              },
              null,
              2
            ),
          },
        ],
        isError: false,
        meta: { egoTaskState: this._buildTaskStateMeta() },
      };
    }

    if (toolName === "snapshot") {
      const header = [
        `Task: ${task.taskId}`,
        `Page URL: ${res.url || ""}`,
        ...(res.title ? [`Page Title: ${this._scrubTaskSecrets(res.title)}`] : []),
        `Scope: ${res.scope || "viewport"}${res.truncated ? " (truncated)" : ""}`,
      ].join("\n");
      const body = this._scrubTaskSecrets(res.snapshot || "").slice(0, 8200);
      return {
        content: [{ type: "text", text: `${header}\n\n${body}` }],
        isError: false,
        meta: { egoTaskState: this._buildTaskStateMeta() },
      };
    }

    return {
      content: [
        {
          type: "text",
          text: this._scrubTaskSecrets(JSON.stringify({ task_id: task.taskId, ...res }, null, 2)).slice(0, 8000),
        },
      ],
      isError: false,
      meta: { egoTaskState: this._buildTaskStateMeta() },
    };
  }

  request(method, params = {}, timeoutMs = DEFAULT_TOOL_TIMEOUT_MS, signal = null, requestOpts = {}) {
    if (this.stopped) {
      return Promise.reject(new Error(`Ego browser engine '${this.id}' is stopped.`));
    }
    if (method === "tools/list") {
      return Promise.resolve({ tools: this.tools });
    }
    if (method !== "tools/call") {
      return Promise.reject(new Error(`Unsupported method '${method}' on EgoBrowserServer.`));
    }

    const toolName = String(params?.name || "").trim();
    const rawArgs = params?.arguments || {};
    const receivedAtMonoMs = performance.now();

    if (toolName === "handoff") {
      this._generation++;
    }
    const enqueuedGen = this._generation;

    const run = this._taskQueue.then(async () => {
      try {
        return await this._executeToolSerialized(
          toolName,
          rawArgs,
          timeoutMs,
          signal,
          enqueuedGen,
          requestOpts,
          receivedAtMonoMs
        );
      } catch (err) {
        const rawErrMsg = err?.message || String(err);
        if (rawErrMsg.includes("UNCONTROLLED_POPUP_DETECTED") && this._task && this._task.status === "active") {
          this._task.status = "compromised_popup";
          this._task.epoch += 1;
          this._generation++;
        } else if (rawErrMsg.includes("User control detected") && this._task && this._task.status === "active") {
          this._task.status = "handed_off";
          this._task.handedOffAt = Date.now();
          this._task.handoffSeq += 1;
          this._task.epoch += 1;
          this._generation++;
        }
        let msg = this._scrubTaskSecrets(rawErrMsg);
        if (toolName === "fill" && typeof rawArgs?.value === "string" && rawArgs.value.length >= 3) {
          msg = msg.split(rawArgs.value).join(`[REDACTED_VALUE len=${rawArgs.value.length}]`);
        }
        return {
          content: [{ type: "text", text: `Error: ${msg.slice(0, 800)}` }],
          isError: true,
          ...(this._task ? { meta: { egoTaskState: this._buildTaskStateMeta() } } : {}),
        };
      }
    });
    this._taskQueue = run.catch(() => {});
    return run;
  }

  async stop() {
    this.stopped = true;
    this._generation++;
    const canClean = Boolean(this._task && this._task.status === "active");
    await this._teardownWorker({ graceful: canClean });
    this._task = null;
  }
}
