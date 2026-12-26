// Local Stdio MCP Aggregator (McpHub):
// Spawns and manages configured local stdio MCP servers, discovers tools, enforces domain/tool policies,
// auto-recovers crashed child processes, and normalizes multimodal MCP content within relay limits.

import crypto from "node:crypto";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import {
  DEFAULT_BLOCKED_DOMAINS,
  domainRulesOverlap,
  evaluateDomainPolicy,
  isDomainAllowed,
  isDomainBlocked,
  normalizeDomainRule,
  parseDomainRule,
  sanitizeDomainList,
  sanitizeDomainPolicy,
} from "../shared/domain-policy.mjs";
import { requiresMandatoryApproval, isUnsafeBrowserCode, validBrowserCode } from "../shared/operation-policy.mjs";
import {
  PROJECT_TASK_INPUT_SCHEMA,
  PROJECT_TASK_MAX_COMPACT_BYTES,
  isProjectTaskName,
  parseProjectTaskArgs,
} from "../shared/project-task.mjs";
import { redactSensitiveText } from "../shared/sensitive.mjs";
import { isPlaywrightServerConfig } from "./browser-snapshot.mjs";
import { isEgoServerConfig } from "./ego-config.mjs";
import { validateHttpUrl } from "./http-mcp.mjs";
import { verifyApprovalContextEnvelope } from "./local-authority.mjs";
import { expandTemplateStr, normalizeMcpContent } from "./mcp-util.mjs";
import {
  FORBIDDEN_TASK_GRANT_ARG_KEYS,
  TaskGrantManager,
  generateTaskGrantKey,
  isEligibleForProjectTestTaskGrant,
  isEligibleForTaskGrant,
  isValidProjectScopeString,
  parseLocalTaskGrantTools,
  serializeRawArgsForGrant,
  validateTaskGrantContext,
} from "./task-grant.mjs";

export { isEgoServerConfig, isPlaywrightServerConfig, normalizeMcpContent };

export const BUILTIN_TOOL_NAMES = new Set([
  "list_dir",
  "read_file",
  "write_file",
  "edit_file",
  "delete_file",
  "grep_search",
  "find_files",
  "project_tree",
  "run_command",
  "system_info",
  "read_files_batch",
  "search_batch",
  "checkpoints",
  "edit_files_batch",
  "batch_tools",
  "job_status",
  "git_diff",
  "code_outline",
  "code_diagnostics",
  "hub_search",
  "hub_call",
]);
export { isDomainBlocked, isDomainAllowed, normalizeDomainRule, evaluateDomainPolicy };

const REASON_REQUIRED_TOOLS = new Set([
  "browser_navigate",
  "browser_click",
  "browser_fill_form",
  "browser_type",
  "browser_select_option",
  "browser_evaluate",
  "browser_run_code_unsafe",
]);

export const SERVER_ID_RE = /^[a-zA-Z0-9_-]{1,48}$/;
const VALID_TRANSPORTS = new Set(["stdio", "http", "sse"]);
const REMOTE_HTTP_TRANSPORTS = new Set(["http", "sse"]);
const VALID_APPROVAL_POLICIES = new Set(["bypass", "auto", "always"]);
const APPROVAL_POLICY_RANK = { bypass: 0, auto: 1, always: 2 };
const PROJECT_TEST_CONFIG_KEYS = new Set([
  "enabled",
  "transport",
  "toolPrefix",
  "helperPath",
  "sha256",
  "root",
  "entry",
  "entrySha256",
  "files",
  "allowTaskGrant",
  "allowTaskEdits",
]);
const PROJECT_TEST_REQUIRED_KEYS = [
  "enabled",
  "transport",
  "toolPrefix",
  "helperPath",
  "sha256",
  "root",
  "entry",
  "entrySha256",
  "files",
];
const PROJECT_TEST_ORIGINAL_NAME_RE = /^run_[0-9a-f]{24}$/;

export function isProjectTestServerConfig(srvCfg = {}) {
  if (!srvCfg || typeof srvCfg !== "object" || Array.isArray(srvCfg)) return false;
  return (
    normalizeTransportInput(srvCfg.transport) === "builtin_test" ||
    String(srvCfg.engine || "").trim().toLowerCase() === "project_test"
  );
}

function isPlainObjectStrict(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function validateProjectTestEntryKeys(rawEntry) {
  if (!isPlainObjectStrict(rawEntry)) {
    throw new Error("Invalid project_test configuration object.");
  }
  for (const k of Object.keys(rawEntry)) {
    if (!PROJECT_TEST_CONFIG_KEYS.has(k)) {
      throw new Error(`Unexpected project_test configuration field '${k}'.`);
    }
  }
  for (const k of PROJECT_TEST_REQUIRED_KEYS) {
    if (!Object.prototype.hasOwnProperty.call(rawEntry, k) || rawEntry[k] === undefined) {
      throw new Error(`Missing required project_test configuration field '${k}'.`);
    }
  }
  if (typeof rawEntry.enabled !== "boolean") {
    throw new Error("project_test.enabled must be a boolean.");
  }
  if (normalizeTransportInput(rawEntry.transport) !== "builtin_test") {
    throw new Error("project_test.transport must be 'builtin_test'.");
  }
  if (typeof rawEntry.toolPrefix !== "string" || !rawEntry.toolPrefix || rawEntry.toolPrefix.length > 64) {
    throw new Error("project_test.toolPrefix must be a non-empty string up to 64 chars.");
  }
  if (rawEntry.allowTaskGrant !== undefined && typeof rawEntry.allowTaskGrant !== "boolean") {
    throw new Error("project_test.allowTaskGrant must be a boolean.");
  }
  if (rawEntry.allowTaskEdits !== undefined && typeof rawEntry.allowTaskEdits !== "boolean") {
    throw new Error("project_test.allowTaskEdits must be a boolean.");
  }
}

function validateProjectTestRunResult(res) {
  if (!isPlainObjectStrict(res)) return null;
  const keys = Object.keys(res);
  if (keys.length !== 3 || !keys.includes("status") || !keys.includes("passed") || !keys.includes("failed")) {
    return null;
  }
  const { status, passed, failed } = res;
  if (status !== "passed" && status !== "failed") return null;
  if (!Number.isSafeInteger(passed) || passed < 0) return null;
  if (!Number.isSafeInteger(failed) || failed < 0) return null;
  const total = passed + failed;
  if (total < 1 || total > 10_000) return null;
  if (status === "passed" && failed !== 0) return null;
  if (status === "failed" && failed < 1) return null;
  return { status, passed, failed };
}

function evaluateProjectTestLiveState(liveState, { requireAuto = false } = {}) {
  if (!liveState || typeof liveState !== "object" || Array.isArray(liveState)) {
    return { ok: false, error: "project_test live state unavailable." };
  }
  if (!Array.isArray(liveState.workspaces) || !Array.isArray(liveState.localWorkspaces)) {
    return { ok: false, error: "project_test workspace state unavailable." };
  }
  if (liveState.policyInvalidated !== false) {
    return { ok: false, error: "project_test policy invalidated." };
  }
  if (liveState.automationStopped !== false) {
    return { ok: false, error: "project_test blocked by automation stop." };
  }
  if (liveState.disableHostCommands !== false) {
    return { ok: false, error: "project_test blocked by disableHostCommands." };
  }
  if (requireAuto) {
    if (liveState.mode !== "auto") {
      return { ok: false, error: "project_test task grant requires auto mode." };
    }
  } else if (liveState.mode !== "auto" && liveState.mode !== "bypass") {
    return { ok: false, error: "project_test blocked in current mode." };
  }
  return { ok: true };
}

const REMOTE_FORBIDDEN_EXEC_FIELDS = [
  "command",
  "args",
  "cwd",
  "env",
  "setEnv",
  "unsetEnvKeys",
  "cliCommand",
  "cliPrefixArgs",
  "egoServerName",
  "engine",
  "profileMode",
  "profileId",
  "allowPersonalProfile",
  "personalProfileAck",
  "helperPath",
  "sha256",
  "root",
  "entry",
  "entrySha256",
  "files",
  "allowTaskGrant",
  "allowTaskEdits",
];
const REMOTE_FORBIDDEN_POLICY_FIELDS = [
  "allowUnsafeBrowserCode",
  "allowTools",
  "denyTools",
  "approvalTools",
  "taskGrantTools",
  "allowedDomains",
  "blockedDomains",
  "strictAllowlist",
];
const REMOTE_PROTECTED_IMMUTABLE_KEYS = [
  ...REMOTE_FORBIDDEN_EXEC_FIELDS.filter(k => k !== "setEnv" && k !== "unsetEnvKeys"),
  ...REMOTE_FORBIDDEN_POLICY_FIELDS,
];
const TASK_GRANT_PROTECTED_KEYS = ["url", "transport", "toolPrefix", "headers", "taskGrantTools", "allowTaskGrant", "allowTaskEdits", "helperPath", "sha256", "root", "entry", "entrySha256", "files"];
const ENV_KEY_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
const HEADER_KEY_RE = /^[A-Za-z0-9-]+$/;

function normalizeTransportInput(raw) {
  return typeof raw === "string" ? raw.trim().toLowerCase() : "";
}

function detectTransport(entry) {
  if (!entry || typeof entry !== "object") return "stdio";
  if (isEgoServerConfig(entry)) return "builtin_ego";
  if (isProjectTestServerConfig(entry)) return "builtin_test";
  if (isPlaywrightServerConfig(entry)) return "builtin";
  const normTr = normalizeTransportInput(entry.transport);
  if (VALID_TRANSPORTS.has(normTr)) return normTr;
  if (typeof entry.url === "string" && entry.url.trim()) return "http";
  return "stdio";
}

function getEffectivePolicyName(raw) {
  if (isEgoServerConfig(raw) || isProjectTestServerConfig(raw)) return "always";
  return VALID_APPROVAL_POLICIES.has(raw?.approvalPolicy) ? raw.approvalPolicy : "bypass";
}

function hasImmutableDiff(prevObj, nextObj) {
  for (const key of REMOTE_PROTECTED_IMMUTABLE_KEYS) {
    if (JSON.stringify(prevObj?.[key]) !== JSON.stringify(nextObj?.[key])) {
      return key;
    }
  }
  return "";
}

export function expandServerEntry(entry, vars = {}) {
  const args = Array.isArray(entry.args) ? entry.args.map((a) => expandTemplateStr(a, vars)) : [];
  const env = {};
  if (entry.env && typeof entry.env === "object" && !Array.isArray(entry.env)) {
    for (const [k, v] of Object.entries(entry.env)) {
      if (v !== undefined && v !== null) env[k] = expandTemplateStr(v, vars);
    }
  }
  const headers = {};
  if (entry.headers && typeof entry.headers === "object" && !Array.isArray(entry.headers)) {
    for (const [k, v] of Object.entries(entry.headers)) {
      if (v !== undefined && v !== null) headers[k] = expandTemplateStr(v, vars);
    }
  }
  return {
    ...entry,
    command: entry.command ? expandTemplateStr(entry.command, vars) : "",
    cwd: entry.cwd ? expandTemplateStr(entry.cwd, vars) : "",
    url: entry.url ? expandTemplateStr(entry.url, vars) : "",
    args,
    env,
    headers,
  };
}

export async function loadRawServersConfig(configPath) {
  if (!configPath) return { servers: {} };
  let raw;
  try {
    raw = await fs.readFile(configPath, "utf-8");
  } catch (err) {
    if (err?.code === "ENOENT") return { servers: {} };
    throw err;
  }

  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new Error(`Invalid JSON in servers config '${configPath}': ${err.message}`);
  }

  const servers = {};
  const rawServers = parsed && typeof parsed.servers === "object" && !Array.isArray(parsed.servers) ? parsed.servers : {};
  for (const [id, entry] of Object.entries(rawServers)) {
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) continue;
    servers[id] = entry;
  }
  return { servers };
}

function formatPlaywrightOrigins(rule, { includeSubdomainWildcard = false } = {}) {
  const parsed = parseDomainRule(rule);
  if (!parsed || !parsed.host) return [];
  const isIpv6 = parsed.host.includes(":");
  const bracketed = isIpv6 ? `[${parsed.host}]` : parsed.host;
  if (parsed.port) {
    return [`http://${bracketed}:${parsed.port}`, `https://${bracketed}:${parsed.port}`];
  }
  const list = [`http://${bracketed}`, `https://${bracketed}`];
  if (isIpv6) {
    list.push(`[${parsed.host}]:*`);
  } else {
    list.push(`http://${parsed.host}:*`, `https://${parsed.host}:*`);
    const isIpv4 = /^\d{1,3}(\.\d{1,3}){3}$/.test(parsed.host);
    if (includeSubdomainWildcard && parsed.host.includes(".") && !isIpv4) {
      list.push(`*.${parsed.host}`, `*.${parsed.host}:*`);
    }
  }
  return list;
}

function isPlaywrightMcpArgs(args = []) {
  return Array.isArray(args) && args.some((a) => {
    const s = String(a ?? "");
    return /@playwright[\\/]mcp/i.test(s) || s === "--blocked-origins" || s === "--allowed-origins";
  });
}

function stripOriginCliFlags(args = []) {
  const out = [];
  for (let i = 0; i < args.length; i++) {
    const a = String(args[i] ?? "");
    if (a === "--blocked-origins" || a === "--allowed-origins") {
      if (i + 1 < args.length && !String(args[i + 1] ?? "").startsWith("--")) {
        i++;
      }
      continue;
    }
    if (a.startsWith("--blocked-origins=") || a.startsWith("--allowed-origins=")) {
      continue;
    }
    out.push(args[i]);
  }
  return out;
}

export function buildEffectiveServerArgs(originalArgs = [], policy = null) {
  const list = Array.isArray(originalArgs) ? [...originalArgs] : [];
  if (!policy || !isPlaywrightMcpArgs(list)) {
    return list;
  }

  const sanitized = sanitizeDomainPolicy(policy, {
    blockedDomains: [],
    allowedDomains: [],
    strictAllowlist: false,
  });
  const baseArgs = stripOriginCliFlags(list);

  const effectiveBlocked = sanitized.blockedDomains.filter(
    (b) => !sanitized.allowedDomains.some((a) => domainRulesOverlap(a, b))
  );
  const blockedPatterns = [];
  const seenBlocked = new Set();
  for (const rule of effectiveBlocked) {
    for (const pat of formatPlaywrightOrigins(rule, { includeSubdomainWildcard: true })) {
      if (!seenBlocked.has(pat)) {
        seenBlocked.add(pat);
        blockedPatterns.push(pat);
      }
    }
  }
  if (blockedPatterns.length > 0) {
    baseArgs.push("--blocked-origins", blockedPatterns.join(";"));
  }

  if (sanitized.strictAllowlist) {
    const allowedPatterns = [];
    const seenAllowed = new Set();
    for (const rule of sanitized.allowedDomains) {
      for (const pat of formatPlaywrightOrigins(rule, { includeSubdomainWildcard: true })) {
        if (!seenAllowed.has(pat)) {
          seenAllowed.add(pat);
          allowedPatterns.push(pat);
        }
      }
    }
    baseArgs.push(
      "--allowed-origins",
      allowedPatterns.length > 0 ? allowedPatterns.join(";") : "https://allowlist-empty.invalid"
    );
  }

  return baseArgs;
}

function mergeSecretMap(existing, { createFallback, setMap, unsetKeys, keyRe, label, isCreate }) {
  const out = existing && typeof existing === "object" && !Array.isArray(existing) ? { ...existing } : {};
  if (Array.isArray(unsetKeys)) {
    for (const rawKey of unsetKeys) {
      const k = String(rawKey || "").trim();
      if (k) delete out[k];
    }
  }
  const src = setMap !== undefined ? setMap : (isCreate ? createFallback : undefined);
  if (src !== undefined) {
    if (!src || typeof src !== "object" || Array.isArray(src)) {
      throw new Error(`${label} must be an object`);
    }
    for (const [rawKey, rawVal] of Object.entries(src)) {
      const k = String(rawKey || "").trim();
      if (!k || !keyRe.test(k) || k.length > 128) {
        throw new Error(`Invalid ${label} key '${rawKey}'`);
      }
      if (rawVal === null || rawVal === undefined) {
        delete out[k];
        continue;
      }
      out[k] = String(rawVal);
    }
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

export class McpHub {
  constructor(opts = {}) {
    this.configPath = opts.configPath || "";
    this.writableConfigPath = opts.writableConfigPath ? path.resolve(opts.writableConfigPath) : "";
    this.projectRoot = opts.projectRoot || process.cwd();
    this.stateDir = opts.stateDir || path.join(os.homedir(), ".gemini-mcp-hub");
    this.vars = {
      PROJECT_ROOT: this.projectRoot,
      STATE_DIR: this.stateDir,
      HOME: os.homedir(),
    };
    this.rawServers = new Map();
    this.servers = new Map();
    this.serverConfigs = new Map();
    this.serverRuntime = new Map();
    this._serverTools = new Map();
    this.exposedSchemas = [];
    this.toolRoutes = new Map();
    this.defaultDomainPolicy = {
      blockedDomains: [...DEFAULT_BLOCKED_DOMAINS],
      allowedDomains: [],
      strictAllowlist: false,
    };
    this.activeDomainPolicy = null;
    this.requireEgoApprovalProof = Boolean(opts.requireEgoApprovalProof);
    this.requireMandatoryApprovalProof =
      opts.requireMandatoryApprovalProof !== undefined ? Boolean(opts.requireMandatoryApprovalProof) : true;
    this.disableHostCommands = Boolean(opts.disableHostCommands);
    this.allowProjectTest = Boolean(opts.allowProjectTest);
    this._verifyProjectTestPaths =
      typeof opts.verifyProjectTestPaths === "function" ? opts.verifyProjectTestPaths : null;
    this._authorizedProjectTestIds = new Set();
    this._projectTestIdsCaptured = false;
    this.getLiveState = typeof opts.getLiveState === "function" ? opts.getLiveState : null;
    this._createProjectTestServer =
      typeof opts.createProjectTestServer === "function" ? opts.createProjectTestServer : null;
    this._consumedMandatoryApprovalIds = new Map();
    this.maxConsumedApprovalIds =
      Number.isInteger(opts.maxConsumedApprovalIds) && opts.maxConsumedApprovalIds > 0
        ? opts.maxConsumedApprovalIds
        : undefined;
    this._taskGrant = new TaskGrantManager();
    this._stopEpoch = 0;
    this.ocrMode = "off";
    this._opQueue = Promise.resolve();
  }

  _hasLocalTaskGrant(rawEntry, serverId = "") {
    if (isProjectTestServerConfig(rawEntry) && rawEntry?.allowTaskGrant === true) {
      return true;
    }
    if (rawEntry && rawEntry.taskGrantTools !== undefined) {
      if (!Array.isArray(rawEntry.taskGrantTools) || rawEntry.taskGrantTools.length > 0) {
        return true;
      }
    }
    if (serverId) {
      for (const route of this.toolRoutes.values()) {
        if (route.serverId === serverId && route.taskGrantKey) return true;
      }
    }
    return false;
  }

  revokeTaskGrant(grantId = "", reason = "task_grant_revoked") {
    return this._taskGrant.revoke(grantId, reason);
  }

  revokeTaskGrantsForServer(serverId, reason = "server_changed") {
    return this._taskGrant.revokeForServer(serverId, reason);
  }

  isTaskGrantRevoked(grantId) {
    return this._taskGrant.isRevoked(grantId);
  }

  isProjectTestTool(name) {
    return this.toolRoutes.get(name)?.engine === "project_test";
  }

  _isStopStale(expectedStopEpoch) {
    return expectedStopEpoch !== undefined && this._stopEpoch !== expectedStopEpoch;
  }

  _findOtherActiveEgo(serverId) {
    return [...this.serverConfigs.entries()].find(
      ([otherId, meta]) => otherId !== serverId && meta?.engine === "ego"
    );
  }

  _isMountStale(serverId, stopEpoch, rawEntry, expectedSrv = undefined) {
    if (
      this._isStopStale(stopEpoch) ||
      this.rawServers.get(serverId) !== rawEntry ||
      rawEntry?.enabled === false
    ) {
      return true;
    }
    if (expectedSrv !== undefined && this.servers.get(serverId) !== expectedSrv) {
      return true;
    }
    return false;
  }

  async _releaseServerInstance(serverId, srv) {
    if (!srv) return;
    await srv.stop().catch(() => {});
    if (this.servers.get(serverId) === srv) {
      this.servers.delete(serverId);
    }
  }

  _enqueueOp(fn) {
    const enqueuedStopEpoch = this._stopEpoch;
    const task = this._opQueue.then(() => fn(enqueuedStopEpoch));
    this._opQueue = task.catch(() => {});
    return task;
  }

  setOcrMode(mode) {
    if (this.disableHostCommands && mode === "win_ocr") {
      this.ocrMode = "off";
      return { updated: false, ocrMode: "off", blocked: true };
    }
    const clean = mode === "win_ocr" ? "win_ocr" : "off";
    const changed = this.ocrMode !== clean;
    this.ocrMode = clean;
    return { updated: changed, ocrMode: this.ocrMode };
  }

  _resolveWritableConfigPath() {
    if (this.writableConfigPath) return this.writableConfigPath;
    const projectDefault = path.resolve(this.projectRoot, "servers.json");
    if (this.configPath) {
      const resolvedCfg = path.resolve(this.configPath);
      const isProjectDefault =
        process.platform === "win32"
          ? resolvedCfg.toLowerCase() === projectDefault.toLowerCase()
          : resolvedCfg === projectDefault;
      if (!isProjectDefault) {
        return resolvedCfg;
      }
    }
    return path.join(this.stateDir, "servers.json");
  }

  async _persistRawConfig() {
    const targetPath = this._resolveWritableConfigPath();
    const dir = path.dirname(targetPath);
    await fs.mkdir(dir, { recursive: true });
    const tmpPath = path.join(dir, `.servers.${process.pid}.${Date.now()}.${Math.random().toString(36).slice(2, 8)}.tmp`);
    const body = JSON.stringify({ servers: Object.fromEntries(this.rawServers.entries()) }, null, 2) + "\n";
    let renamed = false;
    try {
      await fs.writeFile(tmpPath, body, { encoding: "utf-8", mode: 0o600 });
      await fs.rename(tmpPath, targetPath);
      renamed = true;
      this.configPath = targetPath;
      return targetPath;
    } finally {
      if (!renamed) {
        await fs.unlink(tmpPath).catch(() => {});
      }
    }
  }

  async _stopSingleServer(serverId, stopEpoch = this._stopEpoch) {
    this._taskGrant.revokeForServer(serverId, "server_stopped");
    const oldSrv = this.servers.get(serverId);
    if (oldSrv) {
      this.servers.delete(serverId);
      await oldSrv.stop().catch(() => {});
    }
    if (this._isStopStale(stopEpoch)) return;
    this._serverTools.delete(serverId);
    this.serverConfigs.delete(serverId);
  }

  async _startSingleServer(serverId, rawEntry, stopEpoch = this._stopEpoch) {
    const opStopEpoch = stopEpoch;
    if (this._isStopStale(opStopEpoch)) return;
    await this._stopSingleServer(serverId, opStopEpoch);
    if (this._isStopStale(opStopEpoch)) return;
    if (!rawEntry || rawEntry.enabled === false) {
      this.serverRuntime.set(serverId, { status: "disabled", error: "", toolCount: 0 });
      return;
    }

    const srvCfg = expandServerEntry(rawEntry, this.vars);
    const transport = detectTransport(rawEntry);
    if (transport === "builtin_test") {
      if (!this.allowProjectTest) {
        const msg = "project_test requires explicit --servers configuration with verified out-of-workspace config paths.";
        console.error(`[hub] 拒绝加载 builtin_test 服务器 '${serverId}': ${msg}`);
        this.serverRuntime.set(serverId, { status: "error", error: msg, warning: "", toolCount: 0 });
        return;
      }
      if (this._verifyProjectTestPaths) {
        try {
          await this._verifyProjectTestPaths();
        } catch (err) {
          if (this._isStopStale(opStopEpoch)) return;
          const msg = redactSensitiveText(err?.message || "project_test config boundary check failed.").slice(0, 400);
          console.error(`[hub] 拒绝加载 builtin_test 服务器 '${serverId}': ${msg}`);
          this.serverRuntime.set(serverId, { status: "error", error: msg, warning: "", toolCount: 0 });
          return;
        }
      }
      if (this.disableHostCommands) {
        const msg = "project_test is disabled when disableHostCommands=true.";
        console.error(`[hub] 拒绝加载 builtin_test 服务器 '${serverId}': ${msg}`);
        this.serverRuntime.set(serverId, { status: "error", error: msg, warning: "", toolCount: 0 });
        return;
      }
      let factory = this._createProjectTestServer;
      try {
        validateProjectTestEntryKeys(rawEntry);
        if (!factory) {
          ({ createProjectTestServer: factory } = await import("./project-test.mjs"));
        }
      } catch (err) {
        if (this._isStopStale(opStopEpoch)) return;
        const msg = redactSensitiveText(err?.message || String(err)).slice(0, 400);
        console.error(`[hub] 服务器 '${serverId}' 配置初始化失败: ${msg}`);
        this.serverRuntime.set(serverId, { status: "error", error: msg, warning: "", toolCount: 0 });
        return;
      }
      if (this._isMountStale(serverId, opStopEpoch, rawEntry)) {
        return;
      }
      let inst;
      try {
        if (typeof factory !== "function") {
          throw new Error("project_test factory is unavailable.");
        }
        inst = factory(serverId, rawEntry);
        if (
          !inst ||
          typeof inst !== "object" ||
          typeof inst.originalName !== "string" ||
          !PROJECT_TEST_ORIGINAL_NAME_RE.test(inst.originalName) ||
          !isValidProjectScopeString(inst.projectScope) ||
          typeof inst.run !== "function" ||
          typeof inst.stop !== "function"
        ) {
          throw new Error("project_test factory returned an invalid server instance.");
        }
      } catch (err) {
        if (this._isStopStale(opStopEpoch)) return;
        const msg = redactSensitiveText(err?.message || String(err)).slice(0, 400);
        console.error(`[hub] 服务器 '${serverId}' 初始化失败: ${msg}`);
        this.serverRuntime.set(serverId, { status: "error", error: msg, warning: "", toolCount: 0 });
        return;
      }
      const adapterSrv = {
        _projectTestInstance: inst,
        stop: async () => {
          await inst.stop();
        },
      };
      if (this._isMountStale(serverId, opStopEpoch, rawEntry)) {
        await this._releaseServerInstance(serverId, adapterSrv);
        return;
      }
      this.servers.set(serverId, adapterSrv);
      this.serverConfigs.set(serverId, {
        baseCfg: { toolPrefix: rawEntry.toolPrefix },
        originalArgs: [],
        defaultPolicy: { blockedDomains: [], allowedDomains: [], strictAllowlist: true },
        hasExplicitPolicy: true,
        engine: "project_test",
      });
      const prefix = rawEntry.toolPrefix;
      const exposedName = `${prefix}${inst.originalName}`;
      const allowTaskGrant = rawEntry.allowTaskGrant === true;
      const mountId = crypto.randomBytes(8).toString("hex");
      const route = {
        serverId,
        originalName: inst.originalName,
        timeoutSec: 10,
        requireApproval: true,
        mandatoryApproval: true,
        approvalPolicy: "always",
        engine: "project_test",
        transport: "builtin_test",
        readOnlyHint: false,
        allowTaskGrant,
        projectScope: inst.projectScope,
        inLocalTaskGrantTools: allowTaskGrant,
        mountId,
        redactArgs: false,
        noBatch: true,
        allowedDomains: [],
        blockedDomains: [],
        strictAllowlist: true,
        localDomainPolicy: { allowedDomains: [], blockedDomains: [], strictAllowlist: true },
        deviceDomainPolicy: null,
        stripReason: false,
        stripOcr: true,
      };
      if (isEligibleForProjectTestTaskGrant(route)) {
        route.taskGrantKey = generateTaskGrantKey();
      }
      const schema = {
        name: exposedName,
        description: "Run locally pinned isolated project test suite (no arguments).",
        inputSchema: {
          type: "object",
          properties: {},
          additionalProperties: false,
        },
        annotations: {
          readOnlyHint: false,
          destructiveHint: true,
          idempotentHint: false,
          openWorldHint: false,
        },
      };
      const serverToolEntries = [{ schema, route }];
      let serverWarning = "";
      if (rawEntry.allowTaskEdits === true) {
        const scopeLines = inst.projectScope.split("\n");
        if (scopeLines.length < 2) {
          serverWarning = "allowTaskEdits ignored because files[] is empty.";
        } else if (typeof inst.runTask !== "function") {
          await this._releaseServerInstance(serverId, adapterSrv);
          if (this._isStopStale(opStopEpoch)) return;
          const msg = "project_test factory does not support runTask for allowTaskEdits=true.";
          console.error(`[hub] 服务器 '${serverId}' 初始化失败: ${msg}`);
          this.serverRuntime.set(serverId, { status: "error", error: msg, warning: "", toolCount: 0 });
          return;
        } else {
          const taskOriginalName = `task_${inst.originalName.slice(4)}`;
          if (!isProjectTaskName(taskOriginalName)) {
            await this._releaseServerInstance(serverId, adapterSrv);
            if (this._isStopStale(opStopEpoch)) return;
            const msg = "project_test task originalName is invalid.";
            console.error(`[hub] 服务器 '${serverId}' 初始化失败: ${msg}`);
            this.serverRuntime.set(serverId, { status: "error", error: msg, warning: "", toolCount: 0 });
            return;
          }
          const taskExposedName = `${prefix}${taskOriginalName}`;
          const taskRoute = {
            serverId,
            originalName: taskOriginalName,
            timeoutSec: 10,
            requireApproval: true,
            mandatoryApproval: true,
            approvalPolicy: "always",
            engine: "project_test",
            transport: "builtin_test",
            readOnlyHint: false,
            allowTaskGrant,
            allowTaskEdits: true,
            projectScope: inst.projectScope,
            inLocalTaskGrantTools: allowTaskGrant,
            mountId: crypto.randomBytes(8).toString("hex"),
            redactArgs: false,
            noBatch: true,
            allowedDomains: [],
            blockedDomains: [],
            strictAllowlist: true,
            localDomainPolicy: { allowedDomains: [], blockedDomains: [], strictAllowlist: true },
            deviceDomainPolicy: null,
            stripReason: false,
            stripOcr: true,
          };
          if (isEligibleForProjectTestTaskGrant(taskRoute)) {
            taskRoute.taskGrantKey = generateTaskGrantKey();
          }
          const taskSchema = {
            name: taskExposedName,
            description:
              "Edit scoped project files with CAS, run isolated tests, and commit only if all tests pass (human approval required).",
            inputSchema: PROJECT_TASK_INPUT_SCHEMA,
            annotations: {
              readOnlyHint: false,
              destructiveHint: true,
              idempotentHint: false,
              openWorldHint: false,
            },
          };
          serverToolEntries.push({ schema: taskSchema, route: taskRoute });
        }
      }
      this._serverTools.set(serverId, serverToolEntries);
      this.serverRuntime.set(serverId, {
        status: "running",
        error: "",
        warning: serverWarning,
        ...(serverWarning ? { baseWarning: serverWarning } : {}),
        toolCount: serverToolEntries.length,
      });
      return;
    }
    const isEgo = transport === "builtin_ego";
    const originalArgs = Array.isArray(srvCfg.args) ? [...srvCfg.args] : [];
    const hasExplicitPolicy =
      isEgo ||
      Array.isArray(srvCfg.allowedDomains) ||
      Array.isArray(srvCfg.blockedDomains) ||
      typeof srvCfg.strictAllowlist === "boolean";
    const allowedDomains = sanitizeDomainList(srvCfg.allowedDomains);
    const blockedDomains =
      isEgo && !Array.isArray(srvCfg.blockedDomains)
        ? [...DEFAULT_BLOCKED_DOMAINS]
        : sanitizeDomainList(srvCfg.blockedDomains);
    const strictAllowlist =
      typeof srvCfg.strictAllowlist === "boolean"
        ? srvCfg.strictAllowlist
        : isEgo
          ? true
          : allowedDomains.length > 0;
    const defaultPolicy = { blockedDomains, allowedDomains, strictAllowlist };
    const effectivePolicy = this.activeDomainPolicy || (hasExplicitPolicy ? defaultPolicy : null);
    const effectiveArgs = isEgo ? [] : buildEffectiveServerArgs(originalArgs, effectivePolicy);
    const effectiveCfg = { ...srvCfg, args: effectiveArgs };

    let srv;
    try {
      if (transport === "builtin_ego") {
        // Single egoTaskLedger per device: forbid registering multiple enabled ego-browser servers simultaneously.
        const existingEgo = this._findOtherActiveEgo(serverId);
        if (existingEgo) {
          const msg = `Only one enabled ego-browser server is permitted per device (already active: '${existingEgo[0]}').`;
          console.error(`[hub] 拒绝重复启用 ego 服务器 '${serverId}': ${msg}`);
          this.serverRuntime.set(serverId, { status: "error", error: msg, warning: msg, toolCount: 0 });
          return;
        }
        const { EgoBrowserServer } = await import("./ego-browser.mjs");
        // Re-check stop epoch, active raw entry, and single-instance invariant after async module load.
        if (this._isMountStale(serverId, opStopEpoch, rawEntry)) {
          return;
        }
        const existingEgoAfter = this._findOtherActiveEgo(serverId);
        if (existingEgoAfter) {
          const msg = `Only one enabled ego-browser server is permitted per device (already active: '${existingEgoAfter[0]}').`;
          console.error(`[hub] 拒绝重复启用 ego 服务器 '${serverId}': ${msg}`);
          this.serverRuntime.set(serverId, { status: "error", error: msg, warning: msg, toolCount: 0 });
          return;
        }
        srv = new EgoBrowserServer(
          serverId,
          {
            ...srvCfg,
            blockedDomains: defaultPolicy.blockedDomains,
            allowedDomains: defaultPolicy.allowedDomains,
            strictAllowlist: defaultPolicy.strictAllowlist,
            requireApprovalProof: this.requireEgoApprovalProof || Boolean(srvCfg.requireApprovalProof),
          },
          { projectRoot: this.projectRoot, vars: this.vars }
        );
        if (this.activeDomainPolicy) {
          srv.applyDeviceDomainPolicy(this.activeDomainPolicy);
        }
      } else if (transport === "builtin") {
        const { InProcessBrowserServer } = await import("./browser-engine.mjs");
        if (this._isMountStale(serverId, opStopEpoch, rawEntry)) return;
        srv = new InProcessBrowserServer(
          serverId,
          {
            ...srvCfg,
            blockedDomains: (effectivePolicy || defaultPolicy).blockedDomains,
            allowedDomains: (effectivePolicy || defaultPolicy).allowedDomains,
            strictAllowlist: (effectivePolicy || defaultPolicy).strictAllowlist,
          },
          { projectRoot: this.projectRoot, vars: this.vars }
        );
      } else if (transport === "http" || transport === "sse") {
        const { HttpMcpServer } = await import("./http-mcp.mjs");
        if (this._isMountStale(serverId, opStopEpoch, rawEntry)) {
          return;
        }
        srv = new HttpMcpServer(serverId, { ...effectiveCfg, transport }, { vars: this.vars });
      } else {
        const { StdioMcpServer } = await import("./stdio-mcp.mjs");
        if (this._isMountStale(serverId, opStopEpoch, rawEntry)) return;
        srv = new StdioMcpServer(serverId, effectiveCfg, {
          projectRoot: this.projectRoot,
          vars: this.vars,
        });
      }
    } catch (err) {
      if (this._isStopStale(opStopEpoch)) return;
      const msg = redactSensitiveText(err?.message || String(err)).slice(0, 400);
      console.error(`[hub] 服务器 '${serverId}' 配置初始化失败: ${msg}`);
      this.serverRuntime.set(serverId, { status: "error", error: msg, warning: "", toolCount: 0 });
      return;
    }

    if (this._isMountStale(serverId, opStopEpoch, rawEntry)) {
      await this._releaseServerInstance(serverId, srv);
      return;
    }
    this.servers.set(serverId, srv);

    let discovered;
    try {
      discovered = await srv.ensureStarted();
    } catch (err) {
      await this._releaseServerInstance(serverId, srv);
      if (this._isStopStale(opStopEpoch)) return;
      const msg = redactSensitiveText(err?.message || String(err)).slice(0, 400);
      console.error(`[hub] 服务器 '${serverId}' 启动失败，保留配置待重试: ${msg}`);
      this.serverRuntime.set(serverId, { status: "error", error: msg, warning: "", toolCount: 0 });
      return;
    }

    if (this._isMountStale(serverId, opStopEpoch, rawEntry, srv)) {
      await this._releaseServerInstance(serverId, srv);
      return;
    }

    const engineKind = isEgo ? "ego" : transport === "builtin" ? "playwright" : "external";
    this.serverConfigs.set(serverId, {
      baseCfg: srvCfg,
      originalArgs,
      defaultPolicy,
      hasExplicitPolicy,
      engine: engineKind,
    });

    const prefix = typeof srvCfg.toolPrefix === "string" ? srvCfg.toolPrefix : `${serverId}__`;
    const allowSet = Array.isArray(srvCfg.allowTools) && srvCfg.allowTools.length > 0 ? new Set(srvCfg.allowTools) : null;
    const denySet = new Set(Array.isArray(srvCfg.denyTools) ? srvCfg.denyTools : []);
    const approvalToolsSet = new Set(Array.isArray(srvCfg.approvalTools) ? srvCfg.approvalTools : []);
    const taskGrantToolsSet = parseLocalTaskGrantTools(srvCfg.taskGrantTools, serverId);
    const mountId = crypto.randomBytes(8).toString("hex");
    const timeoutSec = Math.max(10, Math.min(Number(srvCfg.timeoutSec || 90), 300));
    const routePolicy = isEgo ? defaultPolicy : (this.activeDomainPolicy || defaultPolicy);
    const normalizedApprovalPolicy = isEgo
      ? "always"
      : (VALID_APPROVAL_POLICIES.has(srvCfg.approvalPolicy) ? srvCfg.approvalPolicy : "bypass");
    const defaultApproval = normalizedApprovalPolicy === "always" || normalizedApprovalPolicy === "auto";

    const entries = [];
    for (const tool of discovered) {
      if (!tool || typeof tool.name !== "string" || !tool.name.trim()) continue;
      const origName = tool.name.trim();
      if (isUnsafeBrowserCode(origName) && (engineKind !== "playwright" || srvCfg.allowUnsafeBrowserCode !== true || this.disableHostCommands)) continue;
      const exposedName = `${prefix}${origName}`;

      if (allowSet && !allowSet.has(origName) && !allowSet.has(exposedName)) continue;
      if (denySet.has(origName) || denySet.has(exposedName)) continue;

      const inLocalApprovalTools = approvalToolsSet.has(origName) || approvalToolsSet.has(exposedName);
      const mandatoryApproval = requiresMandatoryApproval({
        engine: engineKind,
        originalName: origName,
        approvalPolicy: normalizedApprovalPolicy,
        mandatoryApproval: inLocalApprovalTools,
      });
      const requireApproval = mandatoryApproval || defaultApproval || inLocalApprovalTools;
      const noBatch = mandatoryApproval;
      const readOnlyHint = tool.annotations?.readOnlyHint === true;
      const inLocalTaskGrantTools = taskGrantToolsSet.has(origName);
      const taskGrantEligible = isEligibleForTaskGrant({
        inLocalTaskGrantTools,
        engine: engineKind,
        transport,
        approvalPolicy: normalizedApprovalPolicy,
        mandatoryApproval,
        noBatch,
        redactArgs: isEgo,
        readOnlyHint,
      });
      const taskGrantKey = taskGrantEligible ? generateTaskGrantKey() : "";

      const rawSchema =
        tool.inputSchema && typeof tool.inputSchema === "object"
          ? {
              ...tool.inputSchema,
              properties: { ...(tool.inputSchema.properties || {}) },
              ...(Array.isArray(tool.inputSchema.required) ? { required: [...tool.inputSchema.required] } : {}),
            }
          : { type: "object", properties: {} };
      if (!rawSchema.properties || typeof rawSchema.properties !== "object" || Array.isArray(rawSchema.properties)) {
        rawSchema.properties = {};
      }
      const origHasReason = Object.prototype.hasOwnProperty.call(rawSchema.properties, "reason");
      const origHasOcr = Object.prototype.hasOwnProperty.call(rawSchema.properties, "ocr");
      if (!origHasReason) {
        rawSchema.properties.reason = {
          type: "string",
          description: "简短中文说明本次浏览器操作的目的与预期效果，供用户在确认弹窗与控制台审批时查看。",
        };
        if (requireApproval || REASON_REQUIRED_TOOLS.has(origName)) {
          const reqList = Array.isArray(rawSchema.required) ? [...rawSchema.required] : [];
          if (!reqList.includes("reason")) reqList.push("reason");
          rawSchema.required = reqList;
        }
      }

      const schema = {
        name: exposedName,
        description: typeof tool.description === "string" ? tool.description : "",
        inputSchema: rawSchema,
      };
      if (tool.annotations && typeof tool.annotations === "object") {
        schema.annotations = tool.annotations;
      }

      entries.push({
        schema,
        route: {
          serverId,
          originalName: origName,
          timeoutSec,
          requireApproval,
          mandatoryApproval,
          approvalPolicy: normalizedApprovalPolicy,
          engine: engineKind,
          transport,
          readOnlyHint,
          inLocalTaskGrantTools,
          mountId,
          ...(taskGrantKey ? { taskGrantKey } : {}),
          redactArgs: isEgo,
          noBatch,
          allowedDomains: [...routePolicy.allowedDomains],
          blockedDomains: [...routePolicy.blockedDomains],
          strictAllowlist: routePolicy.strictAllowlist,
          localDomainPolicy: {
            allowedDomains: [...defaultPolicy.allowedDomains],
            blockedDomains: [...defaultPolicy.blockedDomains],
            strictAllowlist: defaultPolicy.strictAllowlist,
          },
          deviceDomainPolicy: isEgo && this.activeDomainPolicy ? { ...this.activeDomainPolicy } : null,
          stripReason: !origHasReason,
          stripOcr: !origHasOcr,
        },
      });
    }

    this._serverTools.set(serverId, entries);
    this.serverRuntime.set(serverId, { status: "running", error: "", warning: "", toolCount: entries.length });
  }

  _rebuildIndexes(stopEpoch = this._stopEpoch) {
    if (this._isStopStale(stopEpoch)) return;
    this.exposedSchemas = [];
    this.toolRoutes.clear();

    for (const [serverId, rawEntry] of this.rawServers.entries()) {
      const rt = this.serverRuntime.get(serverId);
      if (rawEntry?.enabled === false) {
        this.serverRuntime.set(serverId, { status: "disabled", error: "", toolCount: 0 });
        continue;
      }
      const entries = this._serverTools.get(serverId) || [];
      let registeredCount = 0;
      const conflicts = [];
      for (const { schema, route } of entries) {
        if (BUILTIN_TOOL_NAMES.has(schema.name) || this.toolRoutes.has(schema.name)) {
          const owner = BUILTIN_TOOL_NAMES.has(schema.name)
            ? "builtin"
            : (this.toolRoutes.get(schema.name)?.serverId || "other");
          conflicts.push(`${schema.name} (owned by ${owner})`);
          console.error(`[hub] 跳过重名工具 '${schema.name}' (server=${serverId}, owner=${owner})`);
          continue;
        }
        this.exposedSchemas.push(schema);
        this.toolRoutes.set(schema.name, route);
        registeredCount++;
      }
      if (rt?.status === "running") {
        const conflictWarn = conflicts.length
          ? `Tool prefix conflict skipped ${conflicts.length} tool(s): ${conflicts.slice(0, 4).join(", ")}${conflicts.length > 4 ? " ..." : ""}`
          : "";
        const baseWarn = typeof rt.baseWarning === "string" ? rt.baseWarning : "";
        const warning = [baseWarn, conflictWarn].filter(Boolean).join("; ");
        this.serverRuntime.set(serverId, {
          status: "running",
          error: "",
          warning,
          ...(baseWarn ? { baseWarning: baseWarn } : {}),
          toolCount: registeredCount,
        });
        console.log(`[hub] 已挂载本地 MCP '${serverId}'，暴露 ${registeredCount} 个工具`);
      }
    }

    // Never merge ego's local allowlist into the shared device/Playwright defaultDomainPolicy!
    const aggBlocked = [];
    const aggAllowed = [];
    let aggStrict = false;
    let nonEgoCount = 0;
    for (const meta of this.serverConfigs.values()) {
      if (meta.engine === "ego" || meta.engine === "project_test") continue;
      nonEgoCount++;
      for (const b of meta.defaultPolicy.blockedDomains) {
        if (!aggBlocked.includes(b)) aggBlocked.push(b);
      }
      for (const a of meta.defaultPolicy.allowedDomains) {
        if (!aggAllowed.includes(a)) aggAllowed.push(a);
      }
      if (meta.defaultPolicy.strictAllowlist) aggStrict = true;
    }
    this.defaultDomainPolicy = nonEgoCount > 0
      ? { blockedDomains: aggBlocked, allowedDomains: aggAllowed, strictAllowlist: aggStrict }
      : { blockedDomains: [...DEFAULT_BLOCKED_DOMAINS], allowedDomains: [], strictAllowlist: false };
  }

  async _replaceAllServers(stopEpoch, { remote = false } = {}) {
    if (this._isStopStale(stopEpoch)) return false;
    this._taskGrant.revoke("", "hub_reloaded");
    const rawCfg = await loadRawServersConfig(this.configPath);
    if (this._isStopStale(stopEpoch)) return false;
    const prevServers = [...this.servers.values()];
    this.servers.clear();
    this.serverConfigs.clear();
    this.serverRuntime.clear();
    this._serverTools.clear();
    this.rawServers.clear();
    await Promise.allSettled(prevServers.map((s) => s.stop()));
    if (this._isStopStale(stopEpoch)) return false;

    const captureIds = !this._projectTestIdsCaptured;
    for (const [id, entry] of Object.entries(rawCfg.servers || {})) {
      if (this._isStopStale(stopEpoch)) return false;
      this.rawServers.set(id, entry);
      if (detectTransport(entry) === "builtin_test") {
        if (remote && (!this.allowProjectTest || !this._authorizedProjectTestIds.has(id))) {
          const msg = "Remote global reload cannot introduce or mount a new project_test server.";
          console.error(`[hub] 拒绝远程重载新增 builtin_test 服务器 '${id}': ${msg}`);
          this.serverRuntime.set(id, { status: "error", error: msg, warning: "", toolCount: 0 });
          continue;
        }
        if (captureIds && this.allowProjectTest) {
          this._authorizedProjectTestIds.add(id);
        }
      }
      await this._startSingleServer(id, entry, stopEpoch);
    }
    if (captureIds) {
      this._projectTestIdsCaptured = true;
    }
    if (this._isStopStale(stopEpoch)) return false;
    this._rebuildIndexes(stopEpoch);
    return true;
  }

  start() {
    return this._enqueueOp(async (stopEpoch) => {
      await this._replaceAllServers(stopEpoch);
    });
  }

  upsertServer(serverId, input = {}, opts = {}) {
    return this._enqueueOp(async (stopEpoch) => {
      if (this._isStopStale(stopEpoch)) {
        return { ok: false, status: 409, error: "Hub stopped before upsert completed" };
      }
      const isRemote = Boolean(opts?.remote);
      const cleanId = typeof serverId === "string" ? serverId.trim() : "";
      if (!SERVER_ID_RE.test(cleanId)) {
        return { ok: false, status: 400, error: "Invalid serverId (1-48 chars: a-zA-Z0-9_-)" };
      }
      if (!input || typeof input !== "object" || Array.isArray(input)) {
        return { ok: false, status: 400, error: "Invalid server config object" };
      }
      if (input.enabled !== undefined && typeof input.enabled !== "boolean") {
        return { ok: false, status: 400, error: "enabled must be a boolean" };
      }

      const prevRaw = this.rawServers.get(cleanId);
      const isCreate = !prevRaw;
      const base = prevRaw ? JSON.parse(JSON.stringify(prevRaw)) : {};
      const prevTransport = prevRaw ? detectTransport(prevRaw) : "";
      const isBuiltinEgo = Boolean(prevRaw && prevTransport === "builtin_ego");
      const isBuiltin = Boolean(prevRaw && prevTransport === "builtin");
      const hasInputTransport = input.transport !== undefined;
      const rawInputTransport = hasInputTransport ? normalizeTransportInput(input.transport) : undefined;
      const prevApprovalPolicy = prevRaw ? getEffectivePolicyName(prevRaw) : "bypass";
      const prevApprovalRank = APPROVAL_POLICY_RANK[prevApprovalPolicy] ?? 0;

      // Prevent remote/console creation or mutation of ego-browser or project_test settings.
      if (isCreate && input.engine === "ego") {
        return {
          ok: false,
          status: 403,
          error: "Built-in ego-browser servers must be configured in local servers.json (not via remote/console).",
        };
      }
      if (
        (isCreate && (rawInputTransport === "builtin_test" || isProjectTestServerConfig(input))) ||
        prevTransport === "builtin_test"
      ) {
        return {
          ok: false,
          status: 403,
          error: "Built-in project_test servers can only be configured in local explicit --servers config (read-only from console/API).",
        };
      }
      if (isBuiltinEgo) {
        const forbiddenEgoFields = [
          ...REMOTE_FORBIDDEN_EXEC_FIELDS,
          ...REMOTE_FORBIDDEN_POLICY_FIELDS,
          "url",
          "headers",
          "setHeaders",
          "unsetHeaderKeys",
          "approvalPolicy",
          ...(isRemote ? ["toolPrefix"] : []),
        ];
        for (const f of forbiddenEgoFields) {
          if (input[f] !== undefined) {
            return {
              ok: false,
              status: 403,
              error: `Built-in ego-browser server '${cleanId}' field '${f}' is read-only from console; edit local servers.json instead.`,
            };
          }
        }
        if (hasInputTransport && rawInputTransport !== "builtin_ego") {
          return {
            ok: false,
            status: 403,
            error: `Built-in ego-browser server '${cleanId}' cannot change transport from console; edit local servers.json instead.`,
          };
        }
        // Generic console may disable an enabled ego server, but MUST NOT remotely enable ego or alter local profile authorization.
        if (input.enabled === true && base.enabled === false) {
          return {
            ok: false,
            status: 403,
            error: `Built-in ego-browser server '${cleanId}' cannot be enabled from the Web Console; enable and authorize profile in local servers.json.`,
          };
        }
        base.enabled = input.enabled !== undefined ? input.enabled : (base.enabled !== false);
        if (input.timeoutSec !== undefined) {
          const t = Number(input.timeoutSec);
          if (!Number.isFinite(t)) {
            return { ok: false, status: 400, error: "timeoutSec must be a number" };
          }
          base.timeoutSec = Math.max(10, Math.min(Math.round(t), 300));
        }
        this.rawServers.set(cleanId, base);
        try {
          await this._persistRawConfig();
        } catch (err) {
          this.rawServers.set(cleanId, prevRaw);
          return { ok: false, status: 500, error: redactSensitiveText(`Failed to persist servers.json: ${err.message}`) };
        }
        if (this._isStopStale(stopEpoch)) {
          return { ok: false, status: 409, error: "Hub stopped before ego server start" };
        }
        await this._startSingleServer(cleanId, base, stopEpoch);
        if (this._isStopStale(stopEpoch)) {
          return { ok: false, status: 409, error: "Hub stopped during ego server start" };
        }
        this._rebuildIndexes(stopEpoch);
        const runtime = this.serverRuntime.get(cleanId) || { status: "error", error: "Unknown state", warning: "", toolCount: 0 };
        return {
          ok: true,
          serverId: cleanId,
          savedPath: this.configPath,
          runtime,
          configuredServers: this.getConfiguredServersSummary(),
        };
      }

      if (isRemote) {
        for (const f of REMOTE_FORBIDDEN_EXEC_FIELDS) {
          if (input[f] !== undefined) {
            return {
              ok: false,
              status: 403,
              error: `Remote modification of execution field '${f}' is forbidden; edit local servers.json instead.`,
            };
          }
        }
        for (const f of REMOTE_FORBIDDEN_POLICY_FIELDS) {
          if (input[f] !== undefined) {
            return {
              ok: false,
              status: 403,
              error: `Remote modification of local policy field '${f}' is forbidden; edit local servers.json instead.`,
            };
          }
        }
        if (isCreate) {
          if (hasInputTransport && !REMOTE_HTTP_TRANSPORTS.has(rawInputTransport)) {
            return {
              ok: false,
              status: 403,
              error: `Remote server creation only permits 'http' or 'sse' transport (got '${rawInputTransport || "empty"}'); configure stdio/builtin servers in local servers.json.`,
            };
          }
          const candidateTransport = detectTransport({
            ...input,
            ...(hasInputTransport ? { transport: rawInputTransport } : {}),
          });
          if (!REMOTE_HTTP_TRANSPORTS.has(candidateTransport)) {
            return {
              ok: false,
              status: 403,
              error: "Remote creation of stdio/builtin MCP servers is forbidden; configure in local servers.json.",
            };
          }
          if (typeof input.url !== "string" || !input.url.trim()) {
            return { ok: false, status: 400, error: "URL is required for HTTP/SSE transport" };
          }
        } else if (prevTransport === "stdio" || prevTransport === "builtin") {
          for (const f of ["url", "headers", "setHeaders", "unsetHeaderKeys"]) {
            if (input[f] !== undefined) {
              return {
                ok: false,
                status: 403,
                error: `Local ${prevTransport} server '${cleanId}' cannot be converted to HTTP/SSE or modified with '${f}' remotely.`,
              };
            }
          }
          if (
            hasInputTransport &&
            rawInputTransport !== prevTransport &&
            !(prevTransport === "builtin" && rawInputTransport === "stdio")
          ) {
            return {
              ok: false,
              status: 403,
              error: `Local ${prevTransport} server '${cleanId}' cannot change transport remotely (requested '${rawInputTransport || "empty"}').`,
            };
          }
          if (input.enabled === true && prevRaw.enabled === false) {
            return {
              ok: false,
              status: 403,
              error: `Local ${prevTransport} server '${cleanId}' cannot be enabled remotely; enable it in local servers.json.`,
            };
          }
          const prevPrefix = typeof prevRaw.toolPrefix === "string" ? prevRaw.toolPrefix : `${cleanId}__`;
          if (input.toolPrefix !== undefined && String(input.toolPrefix) !== prevPrefix) {
            return {
              ok: false,
              status: 403,
              error: `Local ${prevTransport} server '${cleanId}' cannot change toolPrefix remotely.`,
            };
          }
        } else {
          if (hasInputTransport && !REMOTE_HTTP_TRANSPORTS.has(rawInputTransport)) {
            return {
              ok: false,
              status: 403,
              error: `Remote update cannot convert '${cleanId}' to transport '${rawInputTransport || "empty"}'.`,
            };
          }
          if (input.url !== undefined && !String(input.url || "").trim()) {
            return { ok: false, status: 400, error: "URL is required for HTTP/SSE transport" };
          }
          const hasMandatoryTools =
            (Array.isArray(prevRaw.approvalTools) && prevRaw.approvalTools.length > 0) ||
            prevApprovalPolicy === "always" ||
            [...this.toolRoutes.values()].some((r) => r.serverId === cleanId && r.mandatoryApproval);
          const prevPrefix = typeof prevRaw.toolPrefix === "string" ? prevRaw.toolPrefix : `${cleanId}__`;
          if (hasMandatoryTools && input.toolPrefix !== undefined && String(input.toolPrefix) !== prevPrefix) {
            return {
              ok: false,
              status: 403,
              error: `Server '${cleanId}' exposes mandatory-approval tools; toolPrefix cannot be changed remotely.`,
            };
          }
          if (this._hasLocalTaskGrant(prevRaw, cleanId)) {
            for (const f of ["url", "headers", "setHeaders", "unsetHeaderKeys"]) {
              if (input[f] !== undefined) {
                return {
                  ok: false,
                  status: 403,
                  error: `Server '${cleanId}' has local taskGrantTools; field '${f}' cannot be changed remotely.`,
                };
              }
            }
            if (hasInputTransport && rawInputTransport !== prevTransport) {
              return {
                ok: false,
                status: 403,
                error: `Server '${cleanId}' has local taskGrantTools; transport cannot be changed remotely.`,
              };
            }
            if (input.toolPrefix !== undefined && String(input.toolPrefix) !== prevPrefix) {
              return {
                ok: false,
                status: 403,
                error: `Server '${cleanId}' has local taskGrantTools; toolPrefix cannot be changed remotely.`,
              };
            }
            if (input.enabled === true && prevRaw.enabled === false) {
              return {
                ok: false,
                status: 403,
                error: `Disabled server '${cleanId}' has local taskGrantTools and cannot be re-enabled remotely.`,
              };
            }
          }
        }
      }

      let nextTransport;
      if (isBuiltin && (!hasInputTransport || rawInputTransport === "stdio" || rawInputTransport === "builtin")) {
        nextTransport = "builtin";
      } else {
        const rawTr = hasInputTransport ? rawInputTransport : detectTransport(base);
        if (!VALID_TRANSPORTS.has(rawTr)) {
          return { ok: false, status: 400, error: "transport must be 'stdio', 'http', or 'sse'" };
        }
        nextTransport = rawTr;
      }

      base.enabled = input.enabled !== undefined ? input.enabled : (base.enabled !== false);

      if (input.toolPrefix !== undefined) {
        const pfx = String(input.toolPrefix);
        if (pfx.length > 64) {
          return { ok: false, status: 400, error: "toolPrefix exceeds 64 chars" };
        }
        base.toolPrefix = pfx;
      } else if (isCreate) {
        base.toolPrefix = `${cleanId}__`;
      }

      if (input.timeoutSec !== undefined) {
        const t = Number(input.timeoutSec);
        if (!Number.isFinite(t)) {
          return { ok: false, status: 400, error: "timeoutSec must be a number" };
        }
        base.timeoutSec = Math.max(10, Math.min(Math.round(t), 300));
      } else if (base.timeoutSec === undefined) {
        base.timeoutSec = 60;
      }

      if (input.approvalPolicy !== undefined) {
        const ap = String(input.approvalPolicy).trim().toLowerCase();
        if (!VALID_APPROVAL_POLICIES.has(ap)) {
          return { ok: false, status: 400, error: "approvalPolicy must be 'bypass', 'auto', or 'always'" };
        }
        if (isRemote && !isCreate && (APPROVAL_POLICY_RANK[ap] ?? -1) < prevApprovalRank) {
          return {
            ok: false,
            status: 403,
            error: `Remote update cannot lower local approvalPolicy for '${cleanId}' from '${prevApprovalPolicy}' to '${ap}'.`,
          };
        }
        base.approvalPolicy = ap;
      } else if (isCreate) {
        base.approvalPolicy = "auto";
      }

      if (isRemote && !isCreate && (prevTransport === "stdio" || prevTransport === "builtin")) {
        // Preserve existing local execution fields verbatim; only enabled:false, timeoutSec, and stricter approvalPolicy may apply.
      } else if (nextTransport === "stdio" || nextTransport === "builtin") {
        const nextCmd = input.command !== undefined ? String(input.command || "").trim() : String(base.command || "").trim();
        if (!nextCmd) {
          return { ok: false, status: 400, error: "command is required for stdio transport" };
        }
        base.command = nextCmd;

        if (input.args !== undefined) {
          if (!Array.isArray(input.args) || input.args.length > 64) {
            return { ok: false, status: 400, error: "args must be an array of at most 64 strings" };
          }
          base.args = input.args.map((a) => String(a ?? ""));
        } else if (!Array.isArray(base.args)) {
          base.args = [];
        }

        if (input.cwd !== undefined) {
          const cleanCwd = String(input.cwd || "").trim();
          if (cleanCwd) base.cwd = cleanCwd;
          else delete base.cwd;
        }

        if (nextTransport === "stdio" && !isBuiltin) {
          base.transport = "stdio";
        }
        delete base.url;
        delete base.headers;

        try {
          const mergedEnv = mergeSecretMap(base.env, {
            createFallback: input.env,
            setMap: input.setEnv,
            unsetKeys: input.unsetEnvKeys,
            keyRe: ENV_KEY_RE,
            label: "env",
            isCreate,
          });
          if (mergedEnv) base.env = mergedEnv;
          else delete base.env;
        } catch (err) {
          return { ok: false, status: 400, error: err.message };
        }
      } else {
        const nextUrl = input.url !== undefined ? String(input.url || "").trim() : String(base.url || "").trim();
        try {
          validateHttpUrl(expandTemplateStr(nextUrl, this.vars));
        } catch (err) {
          return { ok: false, status: 400, error: err.message };
        }
        base.transport = nextTransport;
        base.url = nextUrl;
        delete base.command;
        delete base.args;
        delete base.cwd;
        delete base.env;

        try {
          const mergedHeaders = mergeSecretMap(base.headers, {
            createFallback: input.headers,
            setMap: input.setHeaders,
            unsetKeys: input.unsetHeaderKeys,
            keyRe: HEADER_KEY_RE,
            label: "headers",
            isCreate,
          });
          if (mergedHeaders) base.headers = mergedHeaders;
          else delete base.headers;
        } catch (err) {
          return { ok: false, status: 400, error: err.message };
        }
      }

      // Final post-normalization invariant gate BEFORE persistence or process spawn.
      if (isRemote) {
        const finalTransport = detectTransport(base);
        if (isCreate && !REMOTE_HTTP_TRANSPORTS.has(finalTransport)) {
          return {
            ok: false,
            status: 403,
            error: "Remote creation of non-HTTP/SSE MCP servers is forbidden.",
          };
        }
        if (!isCreate) {
          if (finalTransport !== prevTransport) {
            return {
              ok: false,
              status: 403,
              error: `Remote update cannot change normalized transport from '${prevTransport}' to '${finalTransport}'.`,
            };
          }
          if (prevTransport === "stdio" || prevTransport === "builtin" || prevTransport === "builtin_ego") {
            const changedField = hasImmutableDiff(prevRaw, base);
            if (changedField) {
              return {
                ok: false,
                status: 403,
                error: `Remote update cannot modify local field '${changedField}' on server '${cleanId}'.`,
              };
            }
            if (prevRaw.enabled === false && base.enabled !== false) {
              return {
                ok: false,
                status: 403,
                error: `Remote update cannot enable disabled local server '${cleanId}'.`,
              };
            }
          }
          if (this._hasLocalTaskGrant(prevRaw, cleanId)) {
            for (const f of TASK_GRANT_PROTECTED_KEYS) {
              if (JSON.stringify(prevRaw?.[f]) !== JSON.stringify(base?.[f])) {
                return {
                  ok: false,
                  status: 403,
                  error: `Remote update cannot modify local task-grant protected field '${f}' on server '${cleanId}'.`,
                };
              }
            }
            if (prevRaw.enabled === false && base.enabled !== false) {
              return {
                ok: false,
                status: 403,
                error: `Remote update cannot enable disabled taskGrantTools server '${cleanId}'.`,
              };
            }
          }
          const finalPolicyRank = APPROVAL_POLICY_RANK[getEffectivePolicyName(base)] ?? 0;
          if (finalPolicyRank < prevApprovalRank) {
            return {
              ok: false,
              status: 403,
              error: `Remote update cannot lower local approvalPolicy for '${cleanId}'.`,
            };
          }
        }
      }

      this.rawServers.set(cleanId, base);
      try {
        await this._persistRawConfig();
      } catch (err) {
        if (prevRaw) this.rawServers.set(cleanId, prevRaw);
        else this.rawServers.delete(cleanId);
        return { ok: false, status: 500, error: redactSensitiveText(`Failed to persist servers.json: ${err.message}`) };
      }

      if (this._isStopStale(stopEpoch)) {
        return { ok: false, status: 409, error: "Hub stopped before server start" };
      }
      await this._startSingleServer(cleanId, base, stopEpoch);
      if (this._isStopStale(stopEpoch)) {
        return { ok: false, status: 409, error: "Hub stopped during server start" };
      }
      this._rebuildIndexes(stopEpoch);
      const runtime = this.serverRuntime.get(cleanId) || { status: "error", error: "Unknown state", toolCount: 0 };
      return {
        ok: true,
        serverId: cleanId,
        savedPath: this.configPath,
        runtime,
        configuredServers: this.getConfiguredServersSummary(),
      };
    });
  }

  deleteServer(serverId, opts = {}) {
    return this._enqueueOp(async (stopEpoch) => {
      if (this._isStopStale(stopEpoch)) {
        return { ok: false, status: 409, error: "Hub stopped before delete completed" };
      }
      const isRemote = Boolean(opts?.remote);
      const cleanId = typeof serverId === "string" ? serverId.trim() : "";
      if (!SERVER_ID_RE.test(cleanId)) {
        return { ok: false, status: 400, error: "Invalid serverId" };
      }
      const prevRaw = this.rawServers.get(cleanId);
      if (!prevRaw) {
        return { ok: false, status: 404, error: `External MCP server '${cleanId}' not found` };
      }
      if (isRemote) {
        const prevTransport = detectTransport(prevRaw);
        if (
          prevTransport === "builtin_ego" ||
          prevTransport === "builtin_test" ||
          prevTransport === "stdio" ||
          prevTransport === "builtin"
        ) {
          return {
            ok: false,
            status: 403,
            error: `Local ${prevTransport} server '${cleanId}' cannot be deleted remotely; disable it or edit local servers.json instead.`,
          };
        }
      }

      this.rawServers.delete(cleanId);
      try {
        await this._persistRawConfig();
      } catch (err) {
        this.rawServers.set(cleanId, prevRaw);
        return { ok: false, status: 500, error: redactSensitiveText(`Failed to persist servers.json: ${err.message}`) };
      }

      if (this._isStopStale(stopEpoch)) {
        return { ok: false, status: 409, error: "Hub stopped before server stop" };
      }
      await this._stopSingleServer(cleanId, stopEpoch);
      if (this._isStopStale(stopEpoch)) {
        return { ok: false, status: 409, error: "Hub stopped during delete" };
      }
      this.serverRuntime.delete(cleanId);
      this._rebuildIndexes(stopEpoch);
      return {
        ok: true,
        serverId: cleanId,
        savedPath: this.configPath,
        configuredServers: this.getConfiguredServersSummary(),
      };
    });
  }

  reloadServer(serverId = "", opts = {}) {
    return this._enqueueOp(async (stopEpoch) => {
      if (this._isStopStale(stopEpoch)) {
        return { ok: false, status: 409, error: "Hub stopped before reload completed" };
      }
      const isRemote = Boolean(opts?.remote);
      const cleanId = typeof serverId === "string" ? serverId.trim() : "";
      if (cleanId) {
        if (!SERVER_ID_RE.test(cleanId)) {
          return { ok: false, status: 400, error: "Invalid serverId" };
        }
        const rawEntry = this.rawServers.get(cleanId);
        if (!rawEntry) {
          return { ok: false, status: 404, error: `External MCP server '${cleanId}' not found` };
        }
        if (isRemote) {
          const tr = detectTransport(rawEntry);
          if (tr === "builtin_ego") {
            return {
              ok: false,
              status: 403,
              error: `Built-in ego-browser server '${cleanId}' cannot be reloaded remotely.`,
            };
          }
          if (tr === "builtin_test") {
            return {
              ok: false,
              status: 403,
              error: `Built-in project_test server '${cleanId}' cannot be reloaded remotely.`,
            };
          }
          if ((tr === "stdio" || tr === "builtin") && rawEntry.enabled === false) {
            return {
              ok: false,
              status: 403,
              error: `Disabled local ${tr} server '${cleanId}' cannot be started or reloaded remotely.`,
            };
          }
          if (this._hasLocalTaskGrant(rawEntry, cleanId) && rawEntry.enabled === false) {
            return {
              ok: false,
              status: 403,
              error: `Disabled taskGrantTools server '${cleanId}' cannot be started or reloaded remotely.`,
            };
          }
        }
        await this._startSingleServer(cleanId, rawEntry, stopEpoch);
        if (this._isStopStale(stopEpoch)) {
          return { ok: false, status: 409, error: "Hub stopped during server reload" };
        }
        this._rebuildIndexes(stopEpoch);
        return {
          ok: true,
          serverId: cleanId,
          runtime: this.serverRuntime.get(cleanId) || { status: "error", error: "", toolCount: 0 },
          configuredServers: this.getConfiguredServersSummary(),
        };
      }

      const ok = await this._replaceAllServers(stopEpoch, { remote: isRemote });
      if (!ok) {
        return { ok: false, status: 409, error: "Hub stopped during reload" };
      }
      return {
        ok: true,
        serverId: "",
        configuredServers: this.getConfiguredServersSummary(),
      };
    });
  }

  getConfiguredServersSummary() {
    const out = [];
    for (const [serverId, raw] of this.rawServers.entries()) {
      const tr = detectTransport(raw);
      const isEgo = tr === "builtin_ego";
      const isTest = tr === "builtin_test";
      const isPw = tr === "builtin";
      const rt = this.serverRuntime.get(serverId) || {
        status: raw.enabled === false ? "disabled" : "error",
        error: "",
        warning: "",
        toolCount: 0,
      };
      const hasTaskTool =
        isTest && (this._serverTools.get(serverId) || []).some((t) => isProjectTaskName(t.route?.originalName));
      out.push({
        serverId,
        enabled: raw.enabled !== false,
        transport: isTest ? "builtin_test" : (isEgo || isPw ? "stdio" : tr),
        isBuiltinBrowser: isPw || isEgo,
        builtinEngine: isEgo ? "ego" : isPw ? "playwright" : isTest ? "project_test" : "",
        readOnlyConfig: isEgo || isTest,
        ...(isTest && raw.allowTaskEdits === true && hasTaskTool ? { allowTaskEdits: true } : {}),
        command: isEgo || isTest || tr === "http" || tr === "sse" ? "" : String(raw.command || ""),
        args: isEgo || isTest || tr === "http" || tr === "sse" ? [] : (Array.isArray(raw.args) ? raw.args.map(String) : []),
        cwd: isEgo || isTest || tr === "http" || tr === "sse" ? "" : String(raw.cwd || ""),
        url: tr === "http" || tr === "sse" ? redactSensitiveText(String(raw.url || "")) : "",
        toolPrefix: typeof raw.toolPrefix === "string" ? raw.toolPrefix : `${serverId}__`,
        timeoutSec: isTest ? 10 : Math.max(10, Math.min(Number(raw.timeoutSec || 90), 300)),
        approvalPolicy:
          isEgo || isTest ? "always" : (VALID_APPROVAL_POLICIES.has(raw.approvalPolicy) ? raw.approvalPolicy : "bypass"),
        envKeys: isEgo || isTest ? [] : (raw.env && typeof raw.env === "object" && !Array.isArray(raw.env) ? Object.keys(raw.env).sort() : []),
        headerKeys:
          isTest
            ? []
            : raw.headers && typeof raw.headers === "object" && !Array.isArray(raw.headers)
              ? Object.keys(raw.headers).sort()
              : [],
        status: rt.status,
        error: redactSensitiveText(rt.error || "").slice(0, 400),
        warning: redactSensitiveText(rt.warning || "").slice(0, 400),
        toolCount: Number(rt.toolCount || 0),
      });
    }
    return out.sort((a, b) => a.serverId.localeCompare(b.serverId));
  }

  getDefaultDomainPolicy() {
    return {
      blockedDomains: [...this.defaultDomainPolicy.blockedDomains],
      allowedDomains: [...this.defaultDomainPolicy.allowedDomains],
      strictAllowlist: Boolean(this.defaultDomainPolicy.strictAllowlist),
    };
  }

  applyDomainPolicy(rawPolicy) {
    return this._enqueueOp(async (stopEpoch) => {
      if (this._isStopStale(stopEpoch)) {
        return { updated: false, restartedServers: [] };
      }
      const nextPolicy = sanitizeDomainPolicy(rawPolicy, this.defaultDomainPolicy);
      const prevPolicy = this.activeDomainPolicy;
      if (
        prevPolicy &&
        prevPolicy.strictAllowlist === nextPolicy.strictAllowlist &&
        JSON.stringify(prevPolicy.blockedDomains) === JSON.stringify(nextPolicy.blockedDomains) &&
        JSON.stringify(prevPolicy.allowedDomains) === JSON.stringify(nextPolicy.allowedDomains)
      ) {
        return { updated: false, restartedServers: [] };
      }

      this.activeDomainPolicy = nextPolicy;
      this._taskGrant.revoke("", "domain_policy_changed");
      for (const route of this.toolRoutes.values()) {
        if (route.engine === "project_test") continue;
        if (route.engine === "ego") {
          // Preserve ego's immutable localDomainPolicy and apply device policy as an intersection!
          route.deviceDomainPolicy = {
            blockedDomains: [...nextPolicy.blockedDomains],
            allowedDomains: [...nextPolicy.allowedDomains],
            strictAllowlist: nextPolicy.strictAllowlist,
          };
          continue;
        }
        route.blockedDomains = [...nextPolicy.blockedDomains];
        route.allowedDomains = [...nextPolicy.allowedDomains];
        route.strictAllowlist = nextPolicy.strictAllowlist;
      }

      const restartedServers = [];
      for (const [serverId, srv] of this.servers.entries()) {
        if (typeof srv.applyDeviceDomainPolicy === "function") {
          srv.applyDeviceDomainPolicy(nextPolicy);
          continue;
        }
        if (typeof srv.applyDomainPolicy === "function") {
          srv.applyDomainPolicy(nextPolicy);
          continue;
        }
        const meta = this.serverConfigs.get(serverId);
        if (!meta) continue;
        const nextArgs = buildEffectiveServerArgs(meta.originalArgs, nextPolicy);
        const curArgs = Array.isArray(srv.cfg?.args) ? srv.cfg.args : [];
        if (JSON.stringify(nextArgs) !== JSON.stringify(curArgs)) {
          srv.cfg = { ...srv.cfg, args: nextArgs };
          await srv.stopForRestart();
          if (this._isStopStale(stopEpoch)) {
            return { updated: false, restartedServers };
          }
          restartedServers.push(serverId);
        }
      }

      return { updated: true, restartedServers };
    });
  }

  getExposedSchemas() {
    return this.exposedSchemas;
  }

  getToolPolicies() {
    const out = {};
    for (const [name, route] of this.toolRoutes.entries()) {
      out[name] = {
        requireApproval: Boolean(route.requireApproval),
        mandatoryApproval: Boolean(route.mandatoryApproval),
        approvalPolicy: route.approvalPolicy || (route.requireApproval ? "auto" : "bypass"),
        engine: route.engine || "external",
        originalName: route.originalName || "",
        redactArgs: Boolean(route.redactArgs),
        noBatch: Boolean(route.noBatch),
        timeoutSec: route.timeoutSec,
        serverId: route.serverId,
        ...(route.engine === "project_test" && route.projectScope ? { projectScope: route.projectScope } : {}),
        ...(route.taskGrantKey ? { taskGrantKey: route.taskGrantKey } : {}),
      };
    }
    return out;
  }

  hasTool(name) {
    return this.toolRoutes.has(name);
  }

  _makeToolError(route, t0, msg, extraMeta = {}) {
    return {
      ok: false,
      content: [{ type: "text", text: msg }],
      text: msg,
      meta: {
        serverId: route.serverId,
        originalName: route.originalName,
        ...(t0 !== null ? { durationMs: Date.now() - t0 } : {}),
        ...extraMeta,
      },
    };
  }

  async _callProjectTestTool({ name, args, opts, route, srv, t0, receivedAtMonoMs, hasTaskGrantCtx }) {
    let grantAuth = null;
    let grantCallHandle = null;
    let taskDeadlineAborted = false;
    const isProjectTask = isProjectTaskName(route.originalName);
    const failTest = (msg, { reason = "", cancelled = false, checkCheckpoints = false } = {}) =>
      this._makeToolError(route, t0, msg, {
        executedInSandbox: false,
        testOutcome: "infra_error",
        ...(cancelled ? { cancelled: true } : {}),
        ...(checkCheckpoints ? { checkCheckpoints: true } : {}),
        ...(reason ? { reason } : {}),
      });
    try {
      if (this.disableHostCommands) {
        return failTest("Error: project_test is disabled when disableHostCommands=true.", {
          reason: "host_commands_disabled",
        });
      }
      let cleanTaskArgs = null;
      let authArgsJson = "{}";
      if (isProjectTask) {
        if (route.allowTaskEdits !== true) {
          return failTest("Error: project_test task editing is not enabled.", {
            reason: "invalid_arguments",
          });
        }
        cleanTaskArgs = parseProjectTaskArgs(args, route.projectScope);
        if (!cleanTaskArgs) {
          return failTest("Error: Invalid project_test task arguments.", {
            reason: "invalid_arguments",
          });
        }
        authArgsJson = JSON.stringify(cleanTaskArgs);
        if (Buffer.byteLength(authArgsJson, "utf8") > PROJECT_TASK_MAX_COMPACT_BYTES) {
          return failTest("Error: project_test task arguments exceed size limit.", {
            reason: "invalid_arguments",
          });
        }
      } else if (!isPlainObjectStrict(args) || Object.keys(args).length !== 0) {
        return failTest("Error: project_test accepts strictly empty arguments {}.", {
          reason: "invalid_arguments",
        });
      }
      const liveStateGetter = typeof opts?.getLiveState === "function" ? opts.getLiveState : this.getLiveState;
      if (typeof liveStateGetter !== "function") {
        return failTest("Error: project_test live state is unavailable.", { reason: "policy_not_ready" });
      }
      const requireAuto = isProjectTask || hasTaskGrantCtx;
      const preLiveVerdict = evaluateProjectTestLiveState(liveStateGetter(), { requireAuto });
      if (!preLiveVerdict.ok) {
        return failTest(`Error: ${preLiveVerdict.error}`, { reason: "policy_not_ready" });
      }
      const hasTaskConsent = (ctx) => ctx?.projectTaskConsent === true;
      const baseReceivedMonoMs = Number.isFinite(opts.receivedAtMonoMs)
        ? Math.min(opts.receivedAtMonoMs, receivedAtMonoMs)
        : receivedAtMonoMs;
      if (hasTaskGrantCtx) {
        if (!isEligibleForProjectTestTaskGrant(route) || !route.taskGrantKey || !route.mountId) {
          return failTest("Error: project_test tool is not eligible for task-grant execution.", {
            reason: "task_grant_verification_failed",
          });
        }
        const parsedCtx = validateTaskGrantContext(opts.taskGrantContext);
        if (!parsedCtx.ok) {
          return failTest(`Error: ${parsedCtx.error}`, { reason: "task_grant_verification_failed" });
        }
        if (parsedCtx.seq === 0) {
          if (isProjectTask && !hasTaskConsent(opts?.approvalContext)) {
            return failTest(
              "Error: project_test task requires approvalContext.projectTaskConsent === true (incompatible or older Worker rejected).",
              { reason: "approval_verification_failed" }
            );
          }
          // Verify ordinary approval envelope FIRST (non-mutating) before touching TaskGrantManager!
          const preProof = verifyApprovalContextEnvelope({
            approvalCtx: opts?.approvalContext,
            expectedToolName: name,
            expectedServerId: route.serverId,
            expectedEngine: "project_test",
            consumedApprovalIds: this._consumedMandatoryApprovalIds,
            receivedAtMonoMs: baseReceivedMonoMs,
            ...(this.maxConsumedApprovalIds !== undefined ? { maxConsumedIds: this.maxConsumedApprovalIds } : {}),
            requireProof: true,
            requireEngine: true,
            requireIssuedTtlMs: true,
            consume: false,
          });
          if (!preProof.ok) {
            return failTest(`Error: ${preProof.error}`, { reason: "approval_verification_failed" });
          }
          if (preProof.approvalId !== parsedCtx.id) {
            return failTest("Error: approvalContext.approvalId must match taskGrantContext.id for seq=0.", {
              reason: "approval_verification_failed",
            });
          }
          const proofRemainingMs = Math.max(0, Math.floor(preProof.expiresAtMonoMs - baseReceivedMonoMs));
          const effectiveTtlMs = Math.min(parsedCtx.ttlMs, proofRemainingMs);
          if (effectiveTtlMs <= 0) {
            return failTest("Error: Approval envelope expired for project_test task-grant initialization.", {
              reason: "approval_verification_failed",
            });
          }
          const auth = this._taskGrant.authorize({
            ctx: { id: parsedCtx.id, key: parsedCtx.key, seq: 0, ttlMs: effectiveTtlMs },
            exposedName: name,
            route,
            argsJson: authArgsJson,
            connSessionId: opts.connSessionId ?? "",
            policyEpoch: opts.policyEpoch ?? 0,
            receivedAtMonoMs: baseReceivedMonoMs,
            nowMonoMs: performance.now(),
          });
          if (!auth.ok) {
            return failTest(`Error: ${auth.error}`, { reason: "task_grant_verification_failed" });
          }
          const consumedProof = verifyApprovalContextEnvelope({
            approvalCtx: opts?.approvalContext,
            expectedToolName: name,
            expectedServerId: route.serverId,
            expectedEngine: "project_test",
            consumedApprovalIds: this._consumedMandatoryApprovalIds,
            receivedAtMonoMs: baseReceivedMonoMs,
            ...(this.maxConsumedApprovalIds !== undefined ? { maxConsumedIds: this.maxConsumedApprovalIds } : {}),
            requireProof: true,
            requireEngine: true,
            requireIssuedTtlMs: true,
            consume: true,
          });
          if (!consumedProof.ok) {
            this._taskGrant.revoke(auth.grantId, "approval_consume_failed");
            return failTest(`Error: ${consumedProof.error}`, { reason: "approval_verification_failed" });
          }
          grantAuth = auth;
        } else {
          if (opts?.approvalContext !== undefined && opts?.approvalContext !== null) {
            return failTest("Error: approvalContext is forbidden on repeat project_test task-grant calls.", {
              reason: "task_grant_verification_failed",
            });
          }
          const auth = this._taskGrant.authorize({
            ctx: { id: parsedCtx.id, key: parsedCtx.key, seq: parsedCtx.seq, ttlMs: parsedCtx.ttlMs },
            exposedName: name,
            route,
            argsJson: authArgsJson,
            connSessionId: opts.connSessionId ?? "",
            policyEpoch: opts.policyEpoch ?? 0,
            receivedAtMonoMs: baseReceivedMonoMs,
            nowMonoMs: performance.now(),
          });
          if (!auth.ok) {
            return failTest(`Error: ${auth.error}`, { reason: "task_grant_verification_failed" });
          }
          grantAuth = auth;
        }
        grantCallHandle = this._taskGrant.beginInFlightCall(grantAuth.grantId, grantAuth.seq, route.serverId, opts?.signal);
      } else {
        // Single-run and bypass MUST always verify out-of-band approval envelope (even in non-production options).
        if (isProjectTask && !hasTaskConsent(opts?.approvalContext)) {
          return failTest(
            "Error: project_test task requires approvalContext.projectTaskConsent === true (incompatible or older Worker rejected).",
            { reason: "approval_verification_failed" }
          );
        }
        const proof = verifyApprovalContextEnvelope({
          approvalCtx: opts?.approvalContext,
          expectedToolName: name,
          expectedServerId: route.serverId,
          expectedEngine: "project_test",
          consumedApprovalIds: this._consumedMandatoryApprovalIds,
          receivedAtMonoMs: baseReceivedMonoMs,
          ...(this.maxConsumedApprovalIds !== undefined ? { maxConsumedIds: this.maxConsumedApprovalIds } : {}),
          requireProof: true,
          requireEngine: true,
          requireIssuedTtlMs: true,
          consume: true,
        });
        if (!proof.ok) {
          return failTest(`Error: ${proof.error}`, { reason: "approval_verification_failed" });
        }
      }

      const inst = srv._projectTestInstance;
      if (!inst || typeof (isProjectTask ? inst.runTask : inst.run) !== "function") {
        if (grantAuth) this._taskGrant.revoke(grantAuth.grantId, "task_grant_infra_failure");
        return failTest("Error: project_test runtime instance is unavailable.", { reason: "task_grant_revoked" });
      }
      const runSignal = grantCallHandle ? grantCallHandle.signal : opts?.signal;
      if (runSignal?.aborted) {
        if (grantAuth) this._taskGrant.revoke(grantAuth.grantId, "task_grant_aborted");
        return failTest("Error: project_test cancelled before execution.", {
          reason: "task_grant_revoked",
          cancelled: true,
        });
      }

      let rawRes;
      let deadlineTimer = null;
      let deadlineAc = null;
      const onRunSignalAbort = () => {
        try {
          deadlineAc?.abort(runSignal?.reason || new Error("task_cancelled"));
        } catch {}
      };
      try {
        if (isProjectTask) {
          deadlineAc = new AbortController();
          if (runSignal) {
            if (runSignal.aborted) onRunSignalAbort();
            else runSignal.addEventListener("abort", onRunSignalAbort, { once: true });
          }
          const maxWaitMs = grantAuth ? Math.max(1, Math.min(10_000, Math.floor(grantAuth.remainingMs))) : 10_000;
          deadlineTimer = setTimeout(() => {
            taskDeadlineAborted = true;
            try {
              deadlineAc.abort(new Error("project_test_timeout"));
            } catch {}
          }, maxWaitMs);
          rawRes = await inst.runTask({
            args: cleanTaskArgs,
            signal: deadlineAc.signal,
            checkpointsDir: path.join(this.stateDir, "checkpoints"),
            getLiveState: () => {
              const st = liveStateGetter();
              if (!st || typeof st !== "object" || Array.isArray(st)) {
                return {
                  workspaces: [],
                  localWorkspaces: [],
                  mode: "readonly",
                  disableHostCommands: true,
                  policyInvalidated: true,
                  automationStopped: false,
                  preflightEdits: "off",
                  windowsSyntaxCheck: null,
                };
              }
              const modeOk = st.mode === "auto";
              return {
                workspaces: st.workspaces,
                localWorkspaces: st.localWorkspaces,
                mode: modeOk ? st.mode : "readonly",
                disableHostCommands: Boolean(this.disableHostCommands || st.disableHostCommands),
                policyInvalidated: Boolean(st.policyInvalidated || !modeOk || deadlineAc.signal.aborted),
                automationStopped: Boolean(st.automationStopped),
                preflightEdits: Object.prototype.hasOwnProperty.call(st, "preflightEdits") ? st.preflightEdits : "off",
                windowsSyntaxCheck: st.windowsSyntaxCheck ?? null,
              };
            },
          });
        } else {
          rawRes = await inst.run({
            signal: runSignal,
            getLiveState: () => {
              const st = liveStateGetter();
              if (!st || typeof st !== "object" || Array.isArray(st)) {
                return {
                  workspaces: [],
                  localWorkspaces: [],
                  mode: "readonly",
                  disableHostCommands: true,
                  policyInvalidated: true,
                  automationStopped: false,
                };
              }
              const grantOk = !grantAuth || st.mode === "auto";
              return {
                workspaces: st.workspaces,
                localWorkspaces: st.localWorkspaces,
                mode: grantOk ? st.mode : "readonly",
                disableHostCommands: Boolean(this.disableHostCommands || st.disableHostCommands),
                policyInvalidated: Boolean(st.policyInvalidated || !grantOk || runSignal?.aborted),
                automationStopped: Boolean(st.automationStopped),
              };
            },
          });
        }
      } finally {
        if (deadlineTimer) clearTimeout(deadlineTimer);
        if (runSignal && deadlineAc) runSignal.removeEventListener("abort", onRunSignalAbort);
      }
      const postLiveVerdict = evaluateProjectTestLiveState(liveStateGetter(), {
        requireAuto: isProjectTask || Boolean(grantAuth),
      });
      if (!postLiveVerdict.ok) {
        if (grantAuth) this._taskGrant.revoke(grantAuth.grantId, "task_grant_policy_changed");
        return failTest(
          isProjectTask
            ? `Error: ${postLiveVerdict.error} Check local checkpoints before retrying.`
            : `Error: ${postLiveVerdict.error}`,
          { reason: "task_grant_revoked", ...(isProjectTask ? { checkCheckpoints: true } : {}) }
        );
      }
      if (
        (deadlineAc && deadlineAc.signal.aborted) ||
        (grantCallHandle && (grantCallHandle.isAborted() || !grantCallHandle.isGrantActive()))
      ) {
        if (grantAuth) this._taskGrant.revoke(grantAuth.grantId, "task_grant_aborted");
        return failTest(
          isProjectTask
            ? "Error: project_test task was aborted, expired, or revoked; check local checkpoints before retrying."
            : "Error: project_test grant was aborted, expired, or revoked.",
          {
            reason: "task_grant_revoked",
            cancelled: true,
            ...(isProjectTask ? { checkCheckpoints: true } : {}),
          }
        );
      }
      const validRes = validateProjectTestRunResult(rawRes);
      if (!validRes) {
        if (grantAuth) this._taskGrant.revoke(grantAuth.grantId, "task_grant_infra_failure");
        return failTest(
          isProjectTask
            ? "Error: project_test task returned an invalid result payload; check local checkpoints before retrying."
            : "Error: project_test returned an invalid result payload.",
          { reason: "invalid_result", ...(isProjectTask ? { checkCheckpoints: true } : {}) }
        );
      }
      if (grantCallHandle && !grantCallHandle.markSucceeded()) {
        this._taskGrant.revoke(grantAuth.grantId, "task_grant_aborted");
        return failTest(
          isProjectTask
            ? "Error: project_test task grant could not be finalized; check local checkpoints before retrying."
            : "Error: project_test grant could not be finalized.",
          {
            reason: "task_grant_revoked",
            cancelled: true,
            ...(isProjectTask ? { checkCheckpoints: true } : {}),
          }
        );
      }
      const payloadText = JSON.stringify(validRes);
      return {
        ok: true,
        content: [{ type: "text", text: payloadText }],
        text: payloadText,
        meta: {
          serverId: route.serverId,
          originalName: route.originalName,
          durationMs: Date.now() - t0,
          executedInSandbox: true,
          testOutcome: validRes.status,
          passed: validRes.passed,
          failed: validRes.failed,
        },
      };
    } catch (err) {
      if (grantAuth) this._taskGrant.revoke(grantAuth.grantId, "task_grant_infra_failure");
      const uncertainWrite =
        isProjectTask &&
        Boolean(
          taskDeadlineAborted ||
            err?.code === "EUNCERTAIN" ||
            err?.meta?.uncertainWrite === true ||
            err?.meta?.journalStatus === "unconfirmed" ||
            err?.meta?.journalStatus === "rollback_failed" ||
            err?.meta?.rolledBack === false
        );
      const msg = uncertainWrite
        ? "Error: project_test task failed with uncertain write state; check local checkpoints before retrying."
        : "Error: project_test execution failed or was cancelled.";
      return this._makeToolError(route, t0, msg, {
        executedInSandbox: false,
        testOutcome: "infra_error",
        ...(uncertainWrite ? { checkCheckpoints: true } : {}),
        ...(taskDeadlineAborted || grantCallHandle?.isAborted() || opts?.signal?.aborted ? { cancelled: true } : {}),
      });
    } finally {
      grantCallHandle?.release();
    }
  }

  async _applyOptionalOcr(content, text, { wantOcr, explicitOcr, signal }) {
    if (!wantOcr) return { content, text };
    const imgBlock = content.find((b) => b && b.type === "image" && typeof b.data === "string" && b.data.length > 0);
    if (!imgBlock) return { content, text };
    const { recognizeImageBuffer } = await import("./ocr.mjs");
    const ocrRes = await recognizeImageBuffer(Buffer.from(imgBlock.data, "base64"), {
      mimeType: imgBlock.mimeType,
      signal,
      disableHostCommands: this.disableHostCommands,
    });
    let ocrNote = "";
    if (ocrRes.ok) {
      const cleanOcr = redactSensitiveText(ocrRes.text || "").trim();
      ocrNote = cleanOcr ? `[Offline OCR]\n${cleanOcr}` : "[Offline OCR: no text detected]";
    } else if (explicitOcr && ocrRes.error) {
      ocrNote = `[Offline OCR unavailable: ${ocrRes.error}]`;
    }
    if (!ocrNote) return { content, text };
    const textIdx = content.findIndex((b) => b && b.type === "text");
    const nextContent =
      textIdx >= 0
        ? content.map((b, idx) =>
            idx === textIdx
              ? { ...b, text: String(b.text || "") ? `${String(b.text || "")}\n\n${ocrNote}` : ocrNote }
              : b
          )
        : [{ type: "text", text: ocrNote }, ...content];
    const nextText = redactSensitiveText(
      nextContent.map((b) => (b.type === "text" ? b.text : `[${b.type}: ${b.mimeType || "binary"}]`)).join("\n")
    ).slice(0, 16384);
    return { content: nextContent, text: nextText };
  }

  async callTool(name, args = {}, opts = {}) {
    const route = this.toolRoutes.get(name);
    if (!route) {
      const msg = `Error: Unknown hub tool '${name}'.`;
      return { ok: false, content: [{ type: "text", text: msg }], text: msg, meta: {} };
    }
    const srv = this.servers.get(route.serverId);
    if (!srv) {
      return this._makeToolError(route, null, `Error: Hub server '${route.serverId}' is not available.`);
    }

    if (typeof args?.url === "string" && args.url.trim()) {
      if (route.engine === "ego") {
        const localVerdict = evaluateDomainPolicy(args.url, route.localDomainPolicy || route);
        if (!localVerdict.allowed) {
          return this._makeToolError(route, null, `Error: Blocked by local ego domain policy (${localVerdict.reason || "denied"}).`);
        }
        if (route.deviceDomainPolicy) {
          const devVerdict = evaluateDomainPolicy(args.url, route.deviceDomainPolicy);
          if (!devVerdict.allowed) {
            return this._makeToolError(route, null, `Error: Blocked by device domain policy (${devVerdict.reason || "denied"}).`);
          }
        }
      } else {
        const verdict = evaluateDomainPolicy(args.url, route);
        if (!verdict.allowed) {
          return this._makeToolError(route, null, verdict.reason);
        }
      }
    }

    const t0 = Date.now();
    const receivedAtMonoMs = performance.now();
    let grantAuth = null;
    let grantCallHandle = null;
    try {
      const hasTaskGrantCtx =
        Boolean(opts && typeof opts === "object") &&
        Object.prototype.hasOwnProperty.call(opts, "taskGrantContext") &&
        opts.taskGrantContext !== undefined;
      let forwardArgs = args && typeof args === "object" && !Array.isArray(args) ? args : {};
      // Never accept forged approval or task-grant envelopes via tool arguments.
      if (Object.prototype.hasOwnProperty.call(forwardArgs, "__approvalContext")) {
        return this._makeToolError(route, t0, "Error: Rejected forbidden reserved parameter '__approvalContext' in tool arguments.");
      }
      for (const forbiddenKey of FORBIDDEN_TASK_GRANT_ARG_KEYS) {
        if (Object.prototype.hasOwnProperty.call(forwardArgs, forbiddenKey)) {
          return this._makeToolError(route, t0, `Error: Rejected forbidden reserved parameter '${forbiddenKey}' in tool arguments.`);
        }
      }
      if (route.engine === "project_test") {
        return await this._callProjectTestTool({ name, args, opts, route, srv, t0, receivedAtMonoMs, hasTaskGrantCtx });
      }
      if (hasTaskGrantCtx) {
        if (route.mandatoryApproval) {
          return this._makeToolError(route, t0, "Error: taskGrantContext is forbidden for mandatory-approval tools.", {
            reason: "task_grant_verification_failed",
          });
        }
        const serialized = serializeRawArgsForGrant(args);
        if (!serialized.ok) {
          return this._makeToolError(route, t0, `Error: ${serialized.error}`, { reason: "task_grant_verification_failed" });
        }
        const auth = this._taskGrant.authorize({
          ctx: opts.taskGrantContext,
          exposedName: name,
          route,
          argsJson: serialized.argsJson,
          connSessionId: opts.connSessionId ?? "",
          policyEpoch: opts.policyEpoch ?? 0,
          receivedAtMonoMs: Number.isFinite(opts.receivedAtMonoMs) ? opts.receivedAtMonoMs : receivedAtMonoMs,
          nowMonoMs: performance.now(),
        });
        if (!auth.ok) {
          return this._makeToolError(route, t0, `Error: ${auth.error}`, { reason: "task_grant_verification_failed" });
        }
        grantAuth = auth;
        grantCallHandle = this._taskGrant.beginInFlightCall(auth.grantId, auth.seq, route.serverId, opts?.signal);
      }
      const wantOcr = !this.disableHostCommands && route.engine !== "ego" && (this.ocrMode === "win_ocr" || forwardArgs.ocr === true);
      if (route.stripReason && Object.prototype.hasOwnProperty.call(forwardArgs, "reason")) {
        const { reason: _omittedReason, ...restArgs } = forwardArgs;
        forwardArgs = restArgs;
      }
      if (route.stripOcr && Object.prototype.hasOwnProperty.call(forwardArgs, "ocr")) {
        const { ocr: _omittedOcr, ...restArgs } = forwardArgs;
        forwardArgs = restArgs;
      }
      if ((route.mandatoryApproval || grantAuth) && Object.prototype.hasOwnProperty.call(forwardArgs, "approval_id")) {
        const { approval_id: _omittedApprovalId, ...restArgs } = forwardArgs;
        forwardArgs = restArgs;
      }
      const unsafe = isUnsafeBrowserCode(route.originalName);
      let approvalDeadline = Infinity;
      const checkBrowserCode = unsafe
        ? () => {
            const live = (opts.getLiveState ?? this.getLiveState)?.();
            if (
              performance.now() >= approvalDeadline ||
              this.servers.get(route.serverId) !== srv ||
              srv.cfg?.allowUnsafeBrowserCode !== true ||
              this.disableHostCommands ||
              live?.disableHostCommands !== false ||
              live.policyInvalidated !== false ||
              live.automationStopped !== false ||
              live.mode !== "auto" ||
              !validBrowserCode(forwardArgs)
            ) {
              throw new Error("Inline browser code requires local opt-in, active auto mode and fresh approval.");
            }
          }
        : null;
      checkBrowserCode?.();
      if (route.mandatoryApproval || unsafe) {
        const proof = verifyApprovalContextEnvelope({
          approvalCtx: opts?.approvalContext,
          expectedToolName: name,
          expectedServerId: route.serverId,
          expectedEngine: route.engine,
          consumedApprovalIds: route.engine !== "ego" ? this._consumedMandatoryApprovalIds : null,
          receivedAtMonoMs: unsafe && Number.isFinite(opts.receivedAtMonoMs) ? Math.min(opts.receivedAtMonoMs, receivedAtMonoMs) : receivedAtMonoMs,
          ...(this.maxConsumedApprovalIds !== undefined ? { maxConsumedIds: this.maxConsumedApprovalIds } : {}),
          requireProof: unsafe || (route.engine === "ego" ? this.requireEgoApprovalProof : this.requireMandatoryApprovalProof),
          requireEngine: true,
          requireIssuedTtlMs: true,
          consume: route.engine !== "ego",
        });
        if (!proof.ok) {
          return this._makeToolError(route, t0, `Error: ${proof.error}`, { reason: "approval_verification_failed" });
        }
        if (unsafe) approvalDeadline = proof.expiresAtMonoMs;
      }
      const reqTimeoutMs = grantAuth
        ? Math.max(1, Math.min(route.timeoutSec * 1000, Math.floor(grantAuth.remainingMs)))
        : route.timeoutSec * 1000;
      const reqSignal = grantCallHandle ? grantCallHandle.signal : opts?.signal;
      const res =
        route.engine === "ego"
          ? await srv.request(
              "tools/call",
              { name: route.originalName, arguments: forwardArgs },
              reqTimeoutMs,
              reqSignal,
              {
                approvalContext: opts?.approvalContext,
                exposedToolName: name,
              }
            )
          : await srv.request(
              "tools/call",
              { name: route.originalName, arguments: forwardArgs },
              reqTimeoutMs,
              reqSignal,
              checkBrowserCode
            );
      if (grantCallHandle && (grantCallHandle.isAborted() || !grantCallHandle.isGrantActive())) {
        if (grantAuth.seq === 0) this._taskGrant.revoke(grantAuth.grantId, "task_grant_init_aborted");
        return this._makeToolError(route, t0, "Error: Task-grant call was aborted or revoked before completion.", {
          reason: "task_grant_revoked",
        });
      }
      const isError = Boolean(res?.isError);
      if (grantAuth && isError && grantAuth.seq === 0) {
        this._taskGrant.revoke(grantAuth.grantId, "task_grant_init_error");
      }
      let { content, text } = normalizeMcpContent(res, isError, { requireValidResult: true });
      if (!isError && wantOcr) {
        ({ content, text } = await this._applyOptionalOcr(content, text, {
          wantOcr,
          explicitOcr: args?.ocr === true,
          signal: reqSignal,
        }));
      }
      if (grantCallHandle && (grantCallHandle.isAborted() || !grantCallHandle.isGrantActive())) {
        if (grantAuth.seq === 0) this._taskGrant.revoke(grantAuth.grantId, "task_grant_init_aborted");
        return this._makeToolError(route, t0, "Error: Task-grant call was aborted, expired, or revoked before completion.", {
          reason: "task_grant_revoked",
        });
      }
      if (grantCallHandle && !isError && !grantCallHandle.markSucceeded()) {
        if (grantAuth.seq === 0) this._taskGrant.revoke(grantAuth.grantId, "task_grant_init_aborted");
        return this._makeToolError(route, t0, "Error: Task-grant call was aborted, expired, or revoked before completion.", {
          reason: "task_grant_revoked",
        });
      }
      return {
        ok: !isError,
        content,
        text,
        meta: {
          serverId: route.serverId,
          originalName: route.originalName,
          durationMs: Date.now() - t0,
          ...(res?.meta?.egoTaskState ? { egoTaskState: res.meta.egoTaskState } : {}),
        },
      };
    } catch (err) {
      if (grantAuth && grantAuth.seq === 0) {
        this._taskGrant.revoke(grantAuth.grantId, "task_grant_infra_failure");
      }
      return this._makeToolError(route, t0, redactSensitiveText(`Error: ${err.message}`));
    } finally {
      grantCallHandle?.release();
    }
  }

  async stop() {
    this._stopEpoch++;
    this._taskGrant.revoke("", "hub_stopped");
    const all = [...this.servers.values()];
    this.servers.clear();
    this.serverConfigs.clear();
    this.serverRuntime.clear();
    this._serverTools.clear();
    this.exposedSchemas = [];
    this.toolRoutes.clear();
    await Promise.allSettled(all.map((s) => s.stop()));
  }
}
