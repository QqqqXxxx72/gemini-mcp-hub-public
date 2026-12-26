// Local Node.js v24 WSS Client:
// Registers with the Worker gateway (with resilient startup retry), maintains persistent outbound WebSocket
// using Hibernation-compatible heartbeat, syncs workspace/policy/token updates, and executes sandboxed local tools.

import crypto from "node:crypto";
import fsSync from "node:fs";
import fs from "node:fs/promises";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import util from "node:util";
import { pathToFileURL } from "node:url";
import { isMutatingFileToolCall } from "../shared/operation-policy.mjs";
import { redactSensitiveText } from "../shared/sensitive.mjs";
import { discoverInitialContext, isContextRelevantPath } from "./context-discovery.mjs";
import {
  APPROVAL_ID_RE,
  freezeWorkspaceEntries,
  hasExplicitLocalOption,
  narrowWorkspacesToLocalCeiling,
  normalizePreflightMode,
  parseStrictLocalBoolean,
  resolveLocalAuthorityOptions,
  validateLocalWorkspaceEntries,
} from "./local-authority.mjs";
import { McpHub, isProjectTestServerConfig, loadRawServersConfig } from "./mcp-hub.mjs";
import { invalidateRealRootsCache, isRealPathInsideRoots, resolveRealCanonical } from "./sandbox.mjs";

let _zlibPromise = null;
function getZlibModule() {
  if (!_zlibPromise) _zlibPromise = import("node:zlib");
  return _zlibPromise;
}

let loadedTools;
async function getToolsModule() {
  // Only a resolved module can own resources. Never enqueue a stale cleanup.
  return loadedTools ??= await import("./tools.mjs");
}

let _protocolModPromise = null;
function getProtocolModule() {
  if (!_protocolModPromise) _protocolModPromise = import("../shared/protocol.mjs");
  return _protocolModPromise;
}

export function getControlPipePath(stateDir) {
  const resolved = path.resolve(String(stateDir || DEFAULT_STATE_DIR)).replace(/[\\/]+$/, "");
  const norm = process.platform === "win32" ? resolved.toLowerCase() : resolved;
  const hash = crypto.createHash("sha256").update(norm).digest("hex").slice(0, 12);
  if (process.platform === "win32") {
    return `\\\\.\\pipe\\gemini-mcp-hub-${hash}`;
  }
  return path.join(resolved, `control-${hash}.sock`);
}

const PROJECT_ROOT = path.resolve(import.meta.dirname, "..");
const DEFAULT_STATE_DIR = path.join(os.homedir(), ".gemini-mcp-hub");

const PONG_TIMEOUT_MS = 25000;
const HEARTBEAT_INTERVAL_MS = 15000;
const CONNECT_TIMEOUT_MS = 5000;
const STABLE_CONN_MS = 15000;
const INITIAL_BACKOFF_MS = 300;
const MAX_BACKOFF_MS = 15000;
const LOG_MAX_BYTES = 5 * 1024 * 1024;

export function setupLogFile(logFilePath) {
  if (!logFilePath) return null;
  const resolved = path.resolve(String(logFilePath));
  fsSync.mkdirSync(path.dirname(resolved), { recursive: true });
  let writtenBytes = 0;
  try {
    const stat = fsSync.statSync(resolved);
    if (stat.size > LOG_MAX_BYTES) {
      const oldPath = `${resolved}.old`;
      fsSync.rmSync(oldPath, { force: true });
      fsSync.renameSync(resolved, oldPath);
    } else {
      writtenBytes = stat.size;
    }
  } catch (err) {
    if (err?.code !== "ENOENT") throw err;
  }

  let fd = fsSync.openSync(resolved, "a", 0o600);
  let closed = false;
  let flushing = false;
  const pendingChunks = [];
  const origLog = console.log;
  const origError = console.error;

  const rotateIfNeededSync = () => {
    if (writtenBytes <= LOG_MAX_BYTES || fd === null) return;
    try {
      fsSync.closeSync(fd);
    } catch {}
    const oldPath = `${resolved}.old`;
    try {
      fsSync.rmSync(oldPath, { force: true });
      fsSync.renameSync(resolved, oldPath);
    } catch {}
    fd = fsSync.openSync(resolved, "a", 0o600);
    writtenBytes = 0;
  };

  const flushPendingSync = () => {
    if (fd === null || pendingChunks.length === 0) return;
    try {
      const buf = Buffer.from(pendingChunks.splice(0).join(""), "utf8");
      fsSync.writeSync(fd, buf, 0, buf.length);
      writtenBytes += buf.length;
    } catch {}
  };

  const closeFdSync = () => {
    if (fd !== null) {
      try {
        fsSync.closeSync(fd);
      } catch {}
      fd = null;
    }
  };

  const flushAsync = async () => {
    if (flushing || closed || fd === null) return;
    flushing = true;
    try {
      while (!closed && fd !== null && pendingChunks.length > 0) {
        const batch = pendingChunks.splice(0, 64).join("");
        const buf = Buffer.from(batch, "utf8");
        await new Promise((resolve) => {
          fsSync.write(fd, buf, 0, buf.length, null, () => resolve());
        });
        writtenBytes += buf.length;
        if (writtenBytes > LOG_MAX_BYTES && !closed) {
          rotateIfNeededSync();
        }
      }
    } catch {
    } finally {
      flushing = false;
      if (closed) {
        flushPendingSync();
        closeFdSync();
      } else if (fd !== null && pendingChunks.length > 0) {
        setImmediate(() => {
          void flushAsync();
        });
      }
    }
  };

  const writeLine = (level, logArgs) => {
    if (closed || fd === null) return;
    const text = redactSensitiveText(util.format(...logArgs));
    const prefix = level ? `${level} ` : "";
    pendingChunks.push(`[${new Date().toISOString()}] ${prefix}${text}\n`);
    if (pendingChunks.length === 1 && !flushing) {
      setImmediate(() => {
        void flushAsync();
      });
    }
  };

  writeLine("", ["=== GeminiMcpHub client started ==="]);

  console.log = (...logArgs) => {
    writeLine("", logArgs);
    try {
      origLog(...logArgs);
    } catch {}
  };
  console.error = (...logArgs) => {
    writeLine("[ERROR]", logArgs);
    try {
      origError(...logArgs);
    } catch {}
  };

  return {
    path: resolved,
    close: () => {
      if (closed) return;
      closed = true;
      console.log = origLog;
      console.error = origError;
      if (!flushing) {
        flushPendingSync();
        closeFdSync();
      }
    },
  };
}

export function parseCliArgs(argv) {
  const args = { subcommand: "" };
  const rest = [...argv];
  if (rest[0] && !rest[0].startsWith("--")) {
    args.subcommand = rest.shift();
  }
  for (let i = 0; i < rest.length; i++) {
    const k = rest[i];
    if (k.startsWith("--")) {
      const body = k.slice(2);
      const eqIdx = body.indexOf("=");
      if (eqIdx >= 0) {
        args[body.slice(0, eqIdx)] = body.slice(eqIdx + 1);
      } else {
        const val = rest[i + 1] && !rest[i + 1].startsWith("--") ? rest[++i] : "true";
        args[body] = val;
      }
    }
  }
  return args;
}

async function readConfigFileStrict(filePath) {
  let raw;
  try {
    raw = await fs.readFile(filePath, "utf-8");
  } catch (err) {
    if (err?.code === "ENOENT") return {};
    throw new Error(`无法读取配置文件 '${filePath}': ${err?.message || err}`);
  }
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new Error(`配置文件 '${filePath}' JSON 解析失败（拒绝回落到默认权限）: ${err?.message || err}`);
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(`配置文件 '${filePath}' 根节点必须是 JSON 对象（拒绝回落到默认权限）`);
  }
  return parsed;
}

async function saveConfig(filePath, cfg) {
  await fs.mkdir(path.dirname(filePath), { recursive: true });
  await fs.writeFile(filePath, JSON.stringify(cfg, null, 2) + "\n", { encoding: "utf-8", mode: 0o600 });
}

async function registerDevice(
  serverUrl,
  clientToken,
  name,
  existingDeviceId = "",
  existingDeviceSecret = "",
  explicitName = false
) {
  const base = serverUrl.replace(/\/+$/, "");
  const res = await fetch(`${base}/api/client/register`, {
    method: "POST",
    redirect: "error",
    headers: {
      "Content-Type": "application/json",
      "X-Client-Token": clientToken,
    },
    body: JSON.stringify({
      deviceId: existingDeviceId,
      deviceSecret: existingDeviceSecret,
      name,
      explicitName,
    }),
    signal: AbortSignal.timeout(15000),
  });
  if (!res.ok) {
    // A proxy error page can include request headers. Keep it out of logs.
    const err = new Error(`注册失败 (HTTP ${res.status})，请核对网关地址和注册凭据。`);
    if (res.status === 400 || res.status === 401 || res.status === 403) {
      err.fatal = true;
    }
    throw err;
  }
  return await res.json();
}

async function registerWithRetry(
  serverUrl,
  clientToken,
  name,
  existingDeviceId,
  existingDeviceSecret,
  maxAttempts = Infinity,
  explicitName = false
) {
  let attempt = 0;
  let delayMs = 2000;
  while (true) {
    attempt++;
    try {
      return await registerDevice(
        serverUrl,
        clientToken,
        name,
        existingDeviceId,
        existingDeviceSecret,
        explicitName
      );
    } catch (err) {
      if (err?.fatal || attempt >= maxAttempts) {
        throw err;
      }
      console.log(`[startup] 注册网关失败 (${err.message})，${Math.round(delayMs / 1000)}s 后第 ${attempt + 1} 次重试...`);
      await new Promise((r) => setTimeout(r, delayMs));
      delayMs = Math.min(delayMs * 2, 30000);
    }
  }
}

const WS_FRAME_MAX_BYTES = 900 * 1024;
const WS_COMPRESS_THRESHOLD = 4096;

function sha256Hex(str) {
  return crypto.createHash("sha256").update(str).digest("hex").slice(0, 24);
}

function capToolResultEnvelope(payload) {
  if (!payload || payload.type !== "tool_result") return payload;
  const out = { ...payload };
  if (Array.isArray(out.content) && out.content.length > 0 && typeof out.text === "string" && out.text.length > 16000) {
    out.text = out.text.slice(0, 16000);
  }
  let jsonStr = JSON.stringify(out);
  if (Buffer.byteLength(jsonStr, "utf8") <= WS_FRAME_MAX_BYTES) {
    return out;
  }
  if (typeof out.text === "string" && out.text.length > 32768) {
    out.text = `${out.text.slice(0, 200000)}\n... [truncated due to 900KB WebSocket frame limit]`;
    jsonStr = JSON.stringify(out);
  }
  if (Buffer.byteLength(jsonStr, "utf8") > WS_FRAME_MAX_BYTES && Array.isArray(out.content)) {
    const trimmed = [];
    let budget = WS_FRAME_MAX_BYTES - 4096;
    for (const item of out.content) {
      const s = JSON.stringify(item);
      if (s.length <= budget) {
        trimmed.push(item);
        budget -= s.length;
      } else if (item?.type === "text" && typeof item.text === "string" && budget > 1024) {
        trimmed.push({ type: "text", text: `${item.text.slice(0, budget - 512)}\n... [truncated due to 900KB frame limit]` });
        budget = 0;
      }
    }
    out.content = trimmed.length ? trimmed : [{ type: "text", text: out.text ? String(out.text).slice(0, 100000) : "... [truncated]" }];
  }
  if (typeof out.text === "string" && Buffer.byteLength(JSON.stringify(out), "utf8") > WS_FRAME_MAX_BYTES) {
    out.text = `${out.text.slice(0, 150000)}\n... [truncated due to 900KB WebSocket frame limit]`;
  }
  return out;
}

async function safeWsSend(ws, payload, { compress = true } = {}) {
  if (!ws || ws.readyState !== WebSocket.OPEN) return false;
  try {
    if (typeof payload === "string") {
      ws.send(payload);
      return true;
    }
    const safePayload = capToolResultEnvelope(payload);
    const jsonStr = JSON.stringify(safePayload);
    const rawBytes = Buffer.from(jsonStr, "utf8");
    if (compress && rawBytes.length > WS_COMPRESS_THRESHOLD) {
      const { default: zlib } = await getZlibModule();
      if (!ws || ws.readyState !== WebSocket.OPEN) return false;
      const compressed = zlib.deflateRawSync(rawBytes);
      const framed = Buffer.allocUnsafe(1 + compressed.length);
      framed[0] = 0x01;
      compressed.copy(framed, 1);
      if (framed.length <= WS_FRAME_MAX_BYTES) {
        ws.send(framed);
        return true;
      }
    }
    ws.send(jsonStr);
    return true;
  } catch {
    return false;
  }
}

async function fileExists(filePath) {
  try {
    await fs.access(filePath);
    return true;
  } catch {
    return false;
  }
}

async function resolveServersConfigPath(args, stateDir) {
  const disableHub = hasExplicitLocalOption(args, "disableHub")
    ? parseStrictLocalBoolean(args.disableHub, "disableHub")
    : hasExplicitLocalOption(args, "disable-hub")
      ? parseStrictLocalBoolean(args["disable-hub"], "--disable-hub")
      : false;
  if (disableHub) return { configPath: "", explicit: false };
  if (typeof args.servers === "string") {
    const raw = args.servers.trim();
    if (!raw || raw.toLowerCase() === "none" || raw === "false") return { configPath: "", explicit: false };
    return { configPath: path.resolve(raw), explicit: true };
  }
  const userServers = path.join(stateDir, "servers.json");
  if (await fileExists(userServers)) return { configPath: userServers, explicit: false };
  const projectServers = path.join(PROJECT_ROOT, "servers.json");
  if (await fileExists(projectServers)) return { configPath: projectServers, explicit: false };
  return { configPath: "", explicit: false };
}

async function assertPathOutsideLocalWorkspaces(filePath, allLocalRealRoots, errorMsg) {
  if (!allLocalRealRoots.length) return;
  const resolved = path.resolve(filePath);
  const realFile = await resolveRealCanonical(resolved);
  const realDir = await resolveRealCanonical(path.dirname(resolved));
  const realParentJoined = path.join(realDir, path.basename(resolved));
  if (
    isRealPathInsideRoots(realFile, allLocalRealRoots, true) ||
    isRealPathInsideRoots(resolved, allLocalRealRoots, true) ||
    isRealPathInsideRoots(realParentJoined, allLocalRealRoots, true)
  ) {
    throw new Error(errorMsg);
  }
}

export function parsePreflightEdits(value, { hasWindowsSyntaxCheck = false } = {}) {
  let mode;
  try {
    mode = normalizePreflightMode(value);
  } catch {
    throw new Error('配置项 \'preflightEdits\' 必须是 "off"、"json" 或 "json-js"（拒绝启动）。');
  }
  if (mode === "json-js" && !hasWindowsSyntaxCheck) {
    throw new Error('配置项 \'preflightEdits\' 设为 "json-js" 时必须同时配置有效的 windowsSyntaxCheck（拒绝启动）。');
  }
  return mode;
}

export async function runClient(cliOptions = null) {
  const args = cliOptions ? { ...cliOptions } : parseCliArgs(process.argv.slice(2));
  const narrowWorkspacesFn =
    typeof cliOptions?.narrowWorkspacesFn === "function" ? cliOptions.narrowWorkspacesFn : narrowWorkspacesToLocalCeiling;
  const logHandle = setupLogFile(args["log-file"] || args.logFile);
  const defaultCfgPath = path.join(DEFAULT_STATE_DIR, "config.json");
  const cfgPath = path.resolve(args.config || defaultCfgPath);
  const stateDir = args.config ? path.dirname(cfgPath) : DEFAULT_STATE_DIR;
  let cfg = await readConfigFileStrict(cfgPath);
  const fallbackWs = path.resolve(PROJECT_ROOT, "workspace");

  if (!cfg.serverUrl && !args.url) {
    const { promptFirstRunConfig } = await import("./secret-prompt.mjs");
    const answers = await promptFirstRunConfig({
      input: cliOptions?.input ?? process.stdin,
      output: cliOptions?.output ?? process.stdout,
      defaultName: args.name || os.hostname(),
      defaultWorkspace: args.workspace || fallbackWs,
      signal: cliOptions?.signal,
    });
    args.url = answers.url;
    args.token = answers.token;
    args.name = answers.name;
    args.workspace = answers.workspace;
  }

  const serverUrl = (args.url || cfg.serverUrl || "").replace(/\/+$/, "");
  const savedUrl = (cfg.serverUrl || "").replace(/\/+$/, "");
  const serverChanged = Boolean(args.url && savedUrl && serverUrl !== savedUrl);

  const clientToken = args.token || (serverChanged ? "" : cfg.clientToken) || "";
  const name = args.name || cfg.name || os.hostname();
  const defaultWorkspace = path.resolve(args.workspace || cfg.defaultWorkspace || fallbackWs);

  const localAuthOpts = resolveLocalAuthorityOptions({ args, cfg });
  const hasCliWorkspacesFile = hasExplicitLocalOption(args, "workspaces-file") || hasExplicitLocalOption(args, "workspacesFile");
  const hasCliWorkspace = hasExplicitLocalOption(args, "workspace");
  const hasCfgWorkspaces = Object.prototype.hasOwnProperty.call(cfg, "workspaces");
  const hasCfgDisableHost = Object.prototype.hasOwnProperty.call(cfg, "disableHostCommands");
  const hasCfgAllowProjDiag = Object.prototype.hasOwnProperty.call(cfg, "allowProjectDiagnostics");
  const hasCfgWindowsSyntax =
    Object.prototype.hasOwnProperty.call(cfg, "windowsSyntaxCheck") && cfg.windowsSyntaxCheck !== undefined;
  let windowsSyntaxCheck = null;
  if (hasCfgWindowsSyntax) {
    const wsxMod = await import("./windows-syntax.mjs");
    windowsSyntaxCheck = wsxMod.parseWindowsSyntaxCheck(cfg.windowsSyntaxCheck);
  }
  const hasCfgPreflightEdits =
    Object.prototype.hasOwnProperty.call(cfg, "preflightEdits") && cfg.preflightEdits !== undefined;
  const preflightEdits = parsePreflightEdits(
    hasCfgPreflightEdits ? cfg.preflightEdits : undefined,
    { hasWindowsSyntaxCheck: Boolean(windowsSyntaxCheck) }
  );
  const effectiveAllowProjectDiagnostics = windowsSyntaxCheck ? false : localAuthOpts.allowProjectDiagnostics;

  let rawLocalCeiling;
  if (hasCliWorkspacesFile) {
    const wsFilePath = path.resolve(String(args["workspaces-file"] || args.workspacesFile));
    const parsedWsFile = JSON.parse(await fs.readFile(wsFilePath, "utf-8"));
    if (!Array.isArray(parsedWsFile)) {
      throw new Error(`--workspaces-file '${wsFilePath}' must contain a JSON array`);
    }
    rawLocalCeiling = parsedWsFile;
  } else if (hasCliWorkspace) {
    rawLocalCeiling = [{ path: defaultWorkspace, enabled: true, readOnly: false, allowedWriteGlobs: [], forbiddenPaths: [] }];
  } else if (hasCfgWorkspaces) {
    if (!Array.isArray(cfg.workspaces)) {
      throw new Error(`配置文件 '${cfgPath}' 的 workspaces 必须是数组（拒绝回落到默认工作区）`);
    }
    rawLocalCeiling = cfg.workspaces;
  } else {
    rawLocalCeiling = [{ path: defaultWorkspace, enabled: true, readOnly: false, allowedWriteGlobs: [], forbiddenPaths: [] }];
  }

  if (!hasCliWorkspacesFile && (hasCliWorkspace || !hasCfgWorkspaces)) {
    await fs.mkdir(defaultWorkspace, { recursive: true });
  }

  const validatedLocalCeiling = await validateLocalWorkspaceEntries(rawLocalCeiling, resolveRealCanonical);
  if (validatedLocalCeiling.rejected.length > 0) {
    const detail = validatedLocalCeiling.rejected
      .map((r) => `#${r.index} (${r.path || "empty"}): ${r.reason}`)
      .join("; ");
    throw new Error(`本机工作区上限配置存在无效条目，已拒绝启动以避免宽松清洗: ${detail}`);
  }
  const localCeilingEntries = validatedLocalCeiling.entries;
  const localCeilingClean = freezeWorkspaceEntries(localCeilingEntries);
  const allLocalRealRoots = localCeilingEntries.map((e) => e.realRoot);

  if (windowsSyntaxCheck || preflightEdits !== "off") {
    const featureLabel = windowsSyntaxCheck ? "windowsSyntaxCheck" : `preflightEdits=${preflightEdits}`;
    const reasonNote = windowsSyntaxCheck
      ? "拒绝通过工作区内配置提供 helper 路径或哈希"
      : "拒绝通过工作区内写入修改本机预检策略";
    await assertPathOutsideLocalWorkspaces(
      cfgPath,
      allLocalRealRoots,
      `启用 ${featureLabel} 时，本机配置文件 '${cfgPath}' 必须位于所有本机 MCP 工作区之外（${reasonNote}）`
    );
  }

  const { configPath: serversConfigPath, explicit: serversConfigExplicit } = await resolveServersConfigPath(
    args,
    stateDir
  );
  let projectTestAuthorized = false;
  const verifyProjectTestPaths = async () => {
    await assertPathOutsideLocalWorkspaces(
      cfgPath,
      allLocalRealRoots,
      `启用 builtin_test (project_test) 时，本机配置文件 '${cfgPath}' 必须位于所有本机 MCP 工作区（含已停用）之外`
    );
    await assertPathOutsideLocalWorkspaces(
      serversConfigPath,
      allLocalRealRoots,
      `启用 builtin_test (project_test) 时，服务配置文件 '${serversConfigPath}' 必须位于所有本机 MCP 工作区（含已停用）之外`
    );
  };
  if (serversConfigPath) {
    const rawServersObj = await loadRawServersConfig(serversConfigPath);
    const hasProjectTest = Object.values(rawServersObj.servers || {}).some((entry) => isProjectTestServerConfig(entry));
    if (hasProjectTest) {
      if (!serversConfigExplicit) {
        throw new Error(
          `配置包含 builtin_test (project_test) 时必须显式传入 --servers <路径>（禁止自动发现 '${serversConfigPath}'）`
        );
      }
      await verifyProjectTestPaths();
      projectTestAuthorized = true;
    }
  }

  const preservedLocalCfg = {
    ...(hasCfgWorkspaces ? { workspaces: cfg.workspaces } : {}),
    ...(hasCfgDisableHost ? { disableHostCommands: cfg.disableHostCommands } : {}),
    ...(hasCfgAllowProjDiag ? { allowProjectDiagnostics: cfg.allowProjectDiagnostics } : {}),
    ...(hasCfgWindowsSyntax ? { windowsSyntaxCheck: cfg.windowsSyntaxCheck } : {}),
    ...(hasCfgPreflightEdits ? { preflightEdits } : {}),
  };

  if (!serverUrl || !clientToken) {
    throw new Error("缺少 --url 或 --token");
  }

  const prevDeviceId = serverChanged ? "" : cfg.deviceId || "";
  const prevDeviceSecret = serverChanged ? "" : cfg.deviceSecret || "";
  const prevGatewayToken = serverChanged ? "" : cfg.gatewayToken || "";
  const maxStartupRetries =
    args.maxStartupRetries !== undefined ? Number(args.maxStartupRetries) : args.subcommand === "init" ? 1 : Infinity;

  const reg = await registerWithRetry(
    serverUrl,
    clientToken,
    name,
    prevDeviceId,
    prevDeviceSecret,
    maxStartupRetries,
    Boolean(args.name)
  );
  cfg = {
    serverUrl,
    clientToken,
    deviceId: reg.deviceId,
    deviceSecret: reg.deviceSecret || prevDeviceSecret,
    name: reg.name,
    mcpUrl: reg.mcpUrl,
    wsUrl: reg.wsUrl,
    gatewayToken: reg.gatewayToken || prevGatewayToken,
    defaultWorkspace,
    ...preservedLocalCfg,
  };
  await saveConfig(cfgPath, cfg);

  console.log("==================================================");
  console.log("GeminiMcpHub 设备已注册 / 就绪:");
  console.log("  Device ID    :", cfg.deviceId);
  console.log("  MCP URL      :", cfg.mcpUrl);
  console.log(
    "  gatewayToken :",
    cfg.gatewayToken ? "(已隐藏；完整值已写入配置文件或见 Web 控制台)" : "(未设置；请检查 Web 控制台)"
  );
  console.log("  配置文件     :", cfgPath);
  console.log("==================================================");

  if (args.subcommand === "init") {
    return { cfg, stop: async () => {} };
  }

  const hub = new McpHub({
    configPath: serversConfigPath,
    projectRoot: PROJECT_ROOT,
    stateDir,
    requireEgoApprovalProof: true,
    requireMandatoryApprovalProof: true,
    disableHostCommands: localAuthOpts.disableHostCommands,
    allowProjectTest: projectTestAuthorized,
    verifyProjectTestPaths: projectTestAuthorized ? verifyProjectTestPaths : null,
    getLiveState: () => ({
      workspaces: [],
      localWorkspaces: localCeilingClean,
      mode: "readonly",
      disableHostCommands: true,
      policyInvalidated: true,
      automationStopped: Boolean(automationStopState.active),
      preflightEdits: "off",
      windowsSyntaxCheck: null,
    }),
  });
  if (serversConfigPath) {
    console.log(`[hub] 加载本地 MCP 配置: ${serversConfigPath}`);
    await hub.start();
    console.log(`[hub] 外部服务器数: ${hub.servers.size}, 外部暴露工具数: ${hub.getExposedSchemas().length}`);
  } else {
    console.log("[hub] 未启用外部 MCP 配置，仅暴露内置工具");
  }

  if (localAuthOpts.disableHostCommands) {
    console.log(
      "[authority] 本机已禁用宿主命令 (disableHostCommands=true)：已阻断 run_command、edit verify、外部诊断检查器、git_diff、原生索引进程与 OCR。注意：本机 servers.json 中显式配置的受信 MCP 服务独立受管，且禁止远端新增/替换/启用。"
    );
  }

  if (windowsSyntaxCheck) {
    console.log(
      "[authority] 已启用本机 Windows JS 隔离静态检查 (windowsSyntaxCheck)：code_diagnostics 强制仅使用隔离助手执行 JS 静态检查，禁止宿主 node --check 与外部检查器。"
    );
  }

  if (preflightEdits !== "off") {
    console.log(`[authority] 已启用本机写入前自动验证 (preflightEdits=${preflightEdits})。`);
  }

  // Start fail-closed: NO workspace scope and readonly mode until the current connection's sync_config is applied.
  const state = {
    mode: "readonly",
    ocrMode: "off",
    workspaces: [],
    localWorkspaces: localCeilingClean,
    disableHostCommands: localAuthOpts.disableHostCommands,
    allowProjectDiagnostics: effectiveAllowProjectDiagnostics,
    windowsSyntaxCheck,
    preflightEdits,
    mcpHubConfiguredServersCount: hub.rawServers.size,
    checkpointsDir: path.join(stateDir, "checkpoints"),
    stateDir,
    contextSummary: null,
  };

  let connSeq = 0;
  function createConnSession(ws) {
    let resolveReady;
    const readyPromise = new Promise((r) => {
      resolveReady = r;
    });
    return {
      id: ++connSeq,
      ws,
      closed: false,
      connId: "",
      workspacesVersion: 0,
      pendingConnId: "",
      pendingVersion: 0,
      ready: false,
      applying: false,
      applyFailed: false,
      domainApplyFailed: false,
      applySeq: 0,
      policyEpoch: 0,
      syncInFlightPromise: null,
      lastRawWorkspacesSig: null,
      lastWorkspacesSig: "",
      lastDomainPolicySig: null,
      lastMode: "readonly",
      readyPromise,
      resolveReady,
    };
  }

  let activeSession = null;
  let automationStopState = { active: false, epoch: 0, stoppedAt: null, reason: "" };
  let contextScanSeq = 0;
  let contextRefreshTimer = null;
  let contextRetryTimer = null;
  let contextRetryAttempt = 0;
  let lastSyncedContextKey = "";

  function isSessionUsable(session) {
    return Boolean(
      session &&
        !stopped &&
        activeSession === session &&
        activeWs === session.ws &&
        !session.closed &&
        session.ready &&
        !session.applying &&
        !session.applyFailed
    );
  }

  function makeLiveStateGetter(session, expectedEpoch, ac) {
    return () => {
      const valid =
        isSessionUsable(session) &&
        !automationStopState.active &&
        session.policyEpoch === expectedEpoch &&
        !ac?.signal?.aborted;
      if (!valid) {
        return {
          mode: "readonly",
          workspaces: [],
          localWorkspaces: localCeilingClean,
          disableHostCommands: true,
          allowProjectDiagnostics: false,
          windowsSyntaxCheck,
          preflightEdits,
          mcpHubConfiguredServersCount: hub.rawServers.size,
          policyInvalidated: true,
          automationStopped: Boolean(automationStopState.active),
        };
      }
      return {
        mode: state.mode,
        workspaces: state.workspaces,
        localWorkspaces: localCeilingClean,
        disableHostCommands: localAuthOpts.disableHostCommands,
        allowProjectDiagnostics: effectiveAllowProjectDiagnostics,
        windowsSyntaxCheck,
        preflightEdits,
        mcpHubConfiguredServersCount: hub.rawServers.size,
        policyInvalidated: false,
        automationStopped: false,
      };
    };
  }

  function isMutatingOrExecTool(name, args) {
    return (
      isMutatingFileToolCall(name, args) ||
      name === "run_command" ||
      name === "code_diagnostics" ||
      hub.hasTool(name)
    );
  }

  function abortActiveOps(predicate, reason = "policy_changed") {
    let aborted = 0;
    for (const [id, entry] of activeControllers.entries()) {
      if (!entry || !predicate(entry, id)) continue;
      aborted++;
      try {
        entry.ac.abort(new Error(reason));
      } catch {}
    }
    return aborted;
  }

  function applyAutomationStop(stopObj, targetWs, session, explicitConnId = "") {
    if (!stopObj || typeof stopObj !== "object" || Array.isArray(stopObj)) return false;
    const rawEpoch = Number(stopObj.epoch);
    if (!Number.isInteger(rawEpoch) || rawEpoch < 0) return false;
    if (rawEpoch < automationStopState.epoch) return false;

    const nextActive = Boolean(stopObj.active);
    const knownConnId = session?.connId || session?.pendingConnId || "";
    const msgConnId = typeof explicitConnId === "string" ? explicitConnId : "";
    if (knownConnId && msgConnId && msgConnId !== knownConnId) return false;

    if (nextActive) {
      const wasActive = automationStopState.active && automationStopState.epoch === rawEpoch;
      automationStopState = {
        active: true,
        epoch: rawEpoch,
        stoppedAt: Number.isFinite(Number(stopObj.stoppedAt)) ? Number(stopObj.stoppedAt) : Date.now(),
        reason: typeof stopObj.reason === "string" ? stopObj.reason.slice(0, 200) : "",
      };
      state.mode = "readonly";
      hub.revokeTaskGrant("", "automation_stopped");
      if (session) {
        session.lastMode = "readonly";
        if (!wasActive) session.policyEpoch++;
      }
      const abortedCount = abortActiveOps(() => true, "automation_stopped");
      loadedTools?.stopToolsSubsystem();
      if (targetWs) {
        void safeWsSend(
          targetWs,
          {
            type: "automation_stop_ack",
            connId: msgConnId || knownConnId,
            epoch: rawEpoch,
            abortedCount,
          },
          { compress: false }
        );
      }
      return true;
    }

    if (automationStopState.active) {
      if (rawEpoch <= automationStopState.epoch) return false;
      automationStopState = { active: false, epoch: rawEpoch, stoppedAt: null, reason: "" };
      // Resume always enters readonly mode locally as well.
      state.mode = "readonly";
      hub.revokeTaskGrant("", "automation_stopped");
      if (session) {
        session.lastMode = "readonly";
        session.policyEpoch++;
      }
      return true;
    }
    if (rawEpoch > automationStopState.epoch) {
      automationStopState = { active: false, epoch: rawEpoch, stoppedAt: null, reason: "" };
    }
    return false;
  }

  function revokeSession(session, reason = "connection_reset") {
    if (session) {
      session.closed = true;
      session.ready = false;
      session.applying = false;
      session.applySeq++;
      session.policyEpoch++;
      session.syncInFlightPromise = null;
      session.resolveReady?.();
      session.resolveReady = null;
    }
    state.workspaces = [];
    state.mode = "readonly";
    state.ocrMode = "off";
    hub.setOcrMode("off");
    hub.revokeTaskGrant("", reason);
    state.contextSummary = null;
    lastSyncedContextKey = "";
    contextRetryAttempt = 0;
    contextScanSeq++;
    invalidateRealRootsCache();
    clearConnectionTimers();
    abortActiveOps(() => true, reason);
    loadedTools?.stopToolsSubsystem();
  }

  function clearContextRetryTimer() {
    if (contextRetryTimer) {
      clearTimeout(contextRetryTimer);
      contextRetryTimer = null;
    }
  }

  function scheduleContextRetry(wsToSync, session, expectedConnId, expectedWorkspacesVersion, expectedPolicyEpoch) {
    clearContextRetryTimer();
    if (!wsToSync || !isSessionUsable(session) || wsToSync !== session.ws) return;
    if (
      expectedConnId !== session.connId ||
      expectedWorkspacesVersion !== session.workspacesVersion ||
      expectedPolicyEpoch !== session.policyEpoch
    ) {
      return;
    }
    const delayMs = Math.min(15000, 1000 * Math.pow(2, Math.min(contextRetryAttempt, 4)));
    contextRetryAttempt++;
    contextRetryTimer = setTimeout(() => {
      contextRetryTimer = null;
      if (!wsToSync || !isSessionUsable(session) || wsToSync !== session.ws) return;
      if (
        expectedConnId !== session.connId ||
        expectedWorkspacesVersion !== session.workspacesVersion ||
        expectedPolicyEpoch !== session.policyEpoch
      ) {
        return;
      }
      void refreshInitialContext(wsToSync, {
        force: true,
        session,
        expectedConnId,
        expectedWorkspacesVersion,
        expectedPolicyEpoch,
      });
    }, delayMs);
    contextRetryTimer.unref?.();
  }

  async function refreshInitialContext(wsToSync = null, opts = {}) {
    const session = opts.session || activeSession;
    if (!isSessionUsable(session)) return null;
    const targetConnId = opts.expectedConnId !== undefined ? String(opts.expectedConnId) : session.connId;
    const targetVer =
      opts.expectedWorkspacesVersion !== undefined ? Number(opts.expectedWorkspacesVersion) : session.workspacesVersion;
    const targetEpoch =
      opts.expectedPolicyEpoch !== undefined ? Number(opts.expectedPolicyEpoch) : session.policyEpoch;
    if (wsToSync && wsToSync !== session.ws) return null;
    const wsSnapshot = Array.isArray(state.workspaces) ? state.workspaces.map((w) => ({ ...w })) : [];
    const mySeq = ++contextScanSeq;
    let ctx;
    try {
      ctx = await discoverInitialContext(wsSnapshot, { ceilingWorkspaces: localCeilingClean });
    } catch (err) {
      console.error(`[context] 发现本地 AGENTS.md/Skills 失败: ${err?.message || err}`);
      if (wsToSync && targetConnId && targetVer > 0) {
        scheduleContextRetry(wsToSync, session, targetConnId, targetVer, targetEpoch);
      }
      return null;
    }
    // Discard stale async scan results across policy updates, reconnects, or stop
    if (mySeq !== contextScanSeq || !isSessionUsable(session)) return null;
    if (
      targetConnId !== session.connId ||
      targetVer !== session.workspacesVersion ||
      targetEpoch !== session.policyEpoch
    ) {
      return null;
    }
    if (wsToSync && wsToSync !== session.ws) return null;
    state.contextSummary = ctx.summary;
    if (wsToSync && targetConnId && targetVer > 0) {
      const syncKey = `${session.id}:${targetConnId}:${targetVer}:${targetEpoch}:${ctx.hash}`;
      if (opts.force || syncKey !== lastSyncedContextKey) {
        const sent = await safeWsSend(
          wsToSync,
          {
            type: "context_sync",
            connId: targetConnId,
            workspacesVersion: targetVer,
            mcpInstructions: ctx.instructions,
          },
          { compress: true }
        );
        if (sent) {
          lastSyncedContextKey = syncKey;
          contextRetryAttempt = 0;
          clearContextRetryTimer();
        } else {
          scheduleContextRetry(wsToSync, session, targetConnId, targetVer, targetEpoch);
        }
      }
    }
    return ctx;
  }

  function scheduleContextRefresh(wsToSync, session, expectedPolicyEpoch, delayMs = 300) {
    if (contextRefreshTimer) clearTimeout(contextRefreshTimer);
    contextRefreshTimer = setTimeout(() => {
      contextRefreshTimer = null;
      if (wsToSync && isSessionUsable(session) && wsToSync === session.ws && session.policyEpoch === expectedPolicyEpoch) {
        void refreshInitialContext(wsToSync, {
          session,
          expectedConnId: session.connId,
          expectedWorkspacesVersion: session.workspacesVersion,
          expectedPolicyEpoch,
        });
      }
    }, delayMs);
    contextRefreshTimer.unref?.();
  }

  let recoveryChain = Promise.resolve();
  let pendingRecoveryPromise = null;

  async function maybeRecoverPendingTransactions(session, expectedEpoch, workspacesSnapshot) {
    if (!isSessionUsable(session) || session.policyEpoch !== expectedEpoch) return;
    try {
      const txDir = path.join(state.checkpointsDir, "transactions");
      const files = await fs.readdir(txDir).catch(() => []);
      if (!files.some((f) => f.endsWith(".json"))) return;
      if (!isSessionUsable(session) || session.policyEpoch !== expectedEpoch) return;
      const tm = await getToolsModule();
      const report = await tm.recoverPendingTransactions?.({
        checkpointsDir: state.checkpointsDir,
        workspaces: workspacesSnapshot,
        ceilingWorkspaces: localCeilingClean,
        workspacesReady: isSessionUsable(session) && session.policyEpoch === expectedEpoch,
        shouldAbortRecovery: () => !isSessionUsable(session) || session.policyEpoch !== expectedEpoch,
      });
      if (report && report.waitingForConfig?.length > 0) {
        console.log(
          `[recovery] ${report.waitingForConfig.length} 个跨工作区事务等待完整工作区配置就绪后再恢复`
        );
      }
      if (report && report.recoveredTransactions > 0) {
        console.log(
          `[recovery] 已恢复 ${report.recoveredTransactions} 个未完成批量事务 (restored=${report.restored.length}, clean=${report.alreadyClean.length}, conflicts=${report.conflicts.length}, failed=${report.failed.length})`
        );
        for (const c of report.conflicts) {
          console.error(
            `[recovery] 冲突保留现场: ${c.filePath} (tx=${c.txId || "?"}, batch=${c.batchId || "-"}, 恢复检查点: ${c.checkpointId})`
          );
        }
        for (const f of report.failed) {
          console.error(
            `[recovery] 恢复失败: ${f.filePath} (tx=${f.txId || "?"}, batch=${f.batchId || "-"}, chk=${f.checkpointId || "-"}): ${f.error}`
          );
        }
      }
      if (report && Array.isArray(report.unreadable) && report.unreadable.length > 0) {
        for (const u of report.unreadable) {
          console.error(`[recovery] 无法读取/解析事务日志 (${u.reason}): ${u.filePath} - ${u.error}`);
        }
      }
      if (report && Array.isArray(report.warnings) && report.warnings.length > 0) {
        for (const w of report.warnings) {
          console.error(`[recovery] 日志告警 (tx=${w.txId || "?"}): ${w.filePath} - ${w.error}`);
        }
      }
    } catch (err) {
      console.error(`[recovery] 崩溃事务恢复检查失败: ${err?.message || err}`);
    }
  }

  function enqueueRecovery(session, expectedEpoch) {
    if (!isSessionUsable(session) || session.policyEpoch !== expectedEpoch) return Promise.resolve();
    const snapshot = Array.isArray(state.workspaces) ? state.workspaces.map((w) => ({ ...w })) : [];
    const run = recoveryChain
      .catch(() => {})
      .then(() => maybeRecoverPendingTransactions(session, expectedEpoch, snapshot));
    recoveryChain = run;
    const tracked = run.finally(() => {
      if (pendingRecoveryPromise === tracked) {
        pendingRecoveryPromise = null;
      }
    });
    pendingRecoveryPromise = tracked;
    return tracked;
  }

  function waitWithAbort(promise, signal, timeoutMs = 0) {
    if (!promise) return Promise.resolve();
    if (signal?.aborted) {
      return Promise.reject(new Error("Operation aborted"));
    }
    return new Promise((resolve, reject) => {
      let timer = null;
      const cleanup = () => {
        if (timer) clearTimeout(timer);
        if (signal) signal.removeEventListener("abort", onAbort);
      };
      const onAbort = () => {
        cleanup();
        reject(new Error("Operation aborted"));
      };
      if (signal) signal.addEventListener("abort", onAbort, { once: true });
      if (timeoutMs > 0) {
        timer = setTimeout(() => {
          cleanup();
          resolve();
        }, timeoutMs);
      }
      Promise.resolve(promise).then(
        (val) => {
          cleanup();
          resolve(val);
        },
        (err) => {
          cleanup();
          reject(err);
        }
      );
    });
  }

  let stopped = false;
  let activeWs = null;
  let backoffMs = INITIAL_BACKOFF_MS;
  let pingTimer = null;
  let reconnectTimer = null;
  let connectTimer = null;
  let stableTimer = null;
  let lastAckedToolsHash = "";
  let lastAckedPoliciesHash = "";
  const activeControllers = new Map();
  const shouldExitOnFatal = cliOptions === null || cliOptions?.exitOnFatalClose === true;
  let pipeServer = null;
  let stopPromise = null;

  const stopImpl = () => {
    if (stopPromise) return stopPromise;
    stopped = true;
    const wsToClose = activeWs;
    activeWs = null;
    if (activeSession) {
      revokeSession(activeSession, "client_stopped");
      activeSession = null;
    } else {
      clearConnectionTimers();
      abortActiveOps(() => true, "client_stopped");
    }
    if (reconnectTimer) {
      clearTimeout(reconnectTimer);
      reconnectTimer = null;
    }
    stopPromise = (async () => {
      if (pipeServer) {
        const srv = pipeServer;
        pipeServer = null;
        await new Promise((res) => srv.close(() => res())).catch(() => {});
      }
      try {
        if (wsToClose) wsToClose.close(1000, "Client shutdown");
      } catch {}
      await hub.stop().catch(() => {});
      loadedTools?.stopToolsSubsystem();
      logHandle?.close();
    })();
    return stopPromise;
  };

  function clearConnectionTimers() {
    if (pingTimer) {
      clearInterval(pingTimer);
      pingTimer = null;
    }
    if (connectTimer) {
      clearTimeout(connectTimer);
      connectTimer = null;
    }
    if (stableTimer) {
      clearTimeout(stableTimer);
      stableTimer = null;
    }
    if (contextRefreshTimer) {
      clearTimeout(contextRefreshTimer);
      contextRefreshTimer = null;
    }
    clearContextRetryTimer();
  }

  function nextJitterDelay(baseMs) {
    const jittered = Math.round(baseMs * (0.5 + 0.5 * Math.random()));
    return Math.max(100, Math.min(MAX_BACKOFF_MS, jittered));
  }

  function advanceBackoff() {
    backoffMs = backoffMs < 800 ? 800 : Math.min(MAX_BACKOFF_MS, Math.round(backoffMs * 2));
  }

  function connect() {
    if (stopped) return;
    if (reconnectTimer) {
      clearTimeout(reconnectTimer);
      reconnectTimer = null;
    }
    if (activeSession) {
      revokeSession(activeSession, "reconnecting");
      activeSession = null;
    }
    const ws = new WebSocket(cfg.wsUrl, {
      headers: {
        "X-Client-Token": cfg.clientToken,
        "X-Device-Id": cfg.deviceId,
        "X-Device-Secret": cfg.deviceSecret,
        "X-Device-Name": encodeURIComponent(cfg.name || ""),
      },
    });
    ws.binaryType = "arraybuffer";
    activeWs = ws;
    const session = createConnSession(ws);
    activeSession = session;
    let lastActivityAt = Date.now();

    const scheduleReconnect = (reason, code = 0, immediate = false) => {
      if (activeWs !== ws) return;
      activeWs = null;
      revokeSession(session, `disconnected:${reason}`);
      if (activeSession === session) activeSession = null;
      if (stopped) return;
      if (code === 4000 || code === 4001) {
        const label =
          code === 4000
            ? "[ws] 检测到同设备新客户端上线 (code=4000)，本客户端停止重连并退出。"
            : "[ws] 该设备已在控制台被删除 (code=4001)，本客户端停止重连并退出。";
        console.log(label);
        Promise.resolve(stopImpl())
          .catch(() => {})
          .finally(() => {
            if (shouldExitOnFatal) {
              process.exit(0);
            }
          });
        return;
      }
      if (reconnectTimer) clearTimeout(reconnectTimer);
      if (immediate) {
        console.log(`[ws] 连接异常 (${reason})，立即丢弃旧连接并重连...`);
        reconnectTimer = setTimeout(connect, 0);
        return;
      }
      const delay = nextJitterDelay(backoffMs);
      advanceBackoff();
      console.log(`[ws] 连接断开 (${reason})，${(delay / 1000).toFixed(2)}s 后自动重连...`);
      reconnectTimer = setTimeout(connect, delay);
    };

    connectTimer = setTimeout(() => {
      if (activeWs !== ws || stopped) return;
      try {
        ws.close(4002, "Handshake timeout");
      } catch {}
      scheduleReconnect("握手超时 (5s)", 4002, false);
    }, CONNECT_TIMEOUT_MS);

    ws.addEventListener("open", () => {
      if (activeWs !== ws || stopped || activeSession !== session || session.closed) return;
      if (connectTimer) {
        clearTimeout(connectTimer);
        connectTimer = null;
      }
      lastActivityAt = Date.now();
      lastSyncedContextKey = "";
      contextRetryAttempt = 0;
      contextScanSeq++;
      if (stableTimer) clearTimeout(stableTimer);
      stableTimer = setTimeout(() => {
        if (activeWs === ws && !stopped) {
          backoffMs = INITIAL_BACKOFF_MS;
        }
      }, STABLE_CONN_MS);
      console.log(`[ws] 已连接到网关 ${cfg.wsUrl}`);
      const exposedSchemas = hub.getExposedSchemas();
      const toolPolicies = hub.getToolPolicies();
      const configuredServers = hub.getConfiguredServersSummary();
      const toolsHash = sha256Hex(JSON.stringify(exposedSchemas));
      const policiesHash = sha256Hex(JSON.stringify(toolPolicies));
      const useDeltaHello =
        lastAckedToolsHash === toolsHash && lastAckedPoliciesHash === policiesHash && Boolean(toolsHash);
      const helloPayload = {
        type: "hello",
        v: 2,
        caps: ["deflate-raw", "delta-hello", "cancel", "automation-stop", "diag-static-only", "context-sync-v2", "project-test-v1", "project-task-v1"],
        host: os.hostname(),
        os: `${process.platform} ${os.release()}`,
        defaultWorkspace,
        defaultDomainPolicy: hub.getDefaultDomainPolicy(),
        configuredServers,
        toolsHash,
        policiesHash,
      };
      if (!useDeltaHello) {
        helloPayload.externalTools = exposedSchemas;
        helloPayload.externalPolicies = toolPolicies;
      }
      safeWsSend(ws, helloPayload, { compress: false });
      if (pingTimer) clearInterval(pingTimer);
      pingTimer = setInterval(() => {
        if (activeWs !== ws || stopped) return;
        if (Date.now() - lastActivityAt > PONG_TIMEOUT_MS) {
          console.log("[ws] 心跳超时，立即弃用旧 socket 并发起重连...");
          try {
            ws.close(4002, "Pong timeout");
          } catch {}
          scheduleReconnect("心跳超时", 4002, true);
          return;
        }
        // Plain-text 'ping' hits RelayHub setWebSocketAutoResponse('ping','pong') without waking the DO
        safeWsSend(ws, "ping");
      }, HEARTBEAT_INTERVAL_MS);
    });

    ws.addEventListener("message", async (ev) => {
      if (activeWs !== ws || stopped || activeSession !== session || session.closed) return;
      lastActivityAt = Date.now();
      let rawText;
      try {
        if (typeof ev.data === "string") {
          rawText = ev.data;
        } else {
          const buf = Buffer.from(ev.data);
          if (buf[0] === 0x01) {
            const { default: zlib } = await getZlibModule();
            rawText = zlib.inflateRawSync(buf.subarray(1)).toString("utf-8");
          } else {
            rawText = buf.toString("utf-8");
          }
        }
      } catch {
        return;
      }
      if (activeWs !== ws || stopped || activeSession !== session || session.closed) return;
      if (rawText === "pong") {
        return;
      }

      let msg;
      try {
        msg = JSON.parse(rawText);
      } catch {
        return;
      }

      if (msg.type === "pong") {
        return;
      }

      const buildHubSyncPayload = () => {
        const exposedSchemas = hub.getExposedSchemas();
        const toolPolicies = hub.getToolPolicies();
        const configuredServers = hub.getConfiguredServersSummary();
        const toolsHash = sha256Hex(JSON.stringify(exposedSchemas));
        const policiesHash = sha256Hex(JSON.stringify(toolPolicies));
        lastAckedToolsHash = toolsHash;
        lastAckedPoliciesHash = policiesHash;
        return {
          type: "schemas_sync",
          externalTools: exposedSchemas,
          externalPolicies: toolPolicies,
          configuredServers,
          toolsHash,
          policiesHash,
        };
      };

      if (msg.type === "need_schemas") {
        safeWsSend(ws, buildHubSyncPayload(), { compress: false });
        return;
      }

      const applyDomainPolicyUpdate = async (domainPolicy, rawDomSig, expectedApplySeq = null) => {
        try {
          const applied = await hub.applyDomainPolicy(domainPolicy);
          if (
            stopped ||
            ws !== activeWs ||
            session !== activeSession ||
            session.closed ||
            (expectedApplySeq !== null && expectedApplySeq !== session.applySeq)
          ) {
            return false;
          }
          session.domainApplyFailed = false;
          session.lastDomainPolicySig = rawDomSig;
          if (applied.updated) {
            const restarted = applied.restartedServers.length ? `，已重载 ${applied.restartedServers.join(", ")}` : "";
            console.log(`[sync] 已应用浏览器域名策略${restarted}`);
          }
          return true;
        } catch (err) {
          if (
            stopped ||
            ws !== activeWs ||
            session !== activeSession ||
            session.closed ||
            (expectedApplySeq !== null && expectedApplySeq !== session.applySeq)
          ) {
            return false;
          }
          session.domainApplyFailed = true;
          hub.revokeTaskGrant("", "domain_policy_failed");
          console.error(`[sync] 应用域名策略失败，已锁定外部 MCP 调用: ${err.message}`);
          return true;
        }
      };

      const applySyncConfig = async (msg) => {
        const exposedSchemas = hub.getExposedSchemas();
        const toolPolicies = hub.getToolPolicies();
        lastAckedToolsHash = sha256Hex(JSON.stringify(exposedSchemas));
        lastAckedPoliciesHash = sha256Hex(JSON.stringify(toolPolicies));

        const hasConnId = typeof msg.connId === "string" && msg.connId.length > 0;
        const rawVer = msg.workspacesVersion !== undefined ? Number(msg.workspacesVersion) : NaN;
        const hasVer = Number.isFinite(rawVer) && rawVer > 0;
        const knownConnId = session.connId || session.pendingConnId;
        const knownVer = Math.max(session.workspacesVersion, session.pendingVersion);

        // Reject late/stale sync_config messages from a different connection or older version.
        if (knownConnId) {
          if (hasConnId && msg.connId !== knownConnId) {
            console.error(`[sync] 已拒绝旧连接/异连接 sync_config (connId=${msg.connId}, active=${knownConnId})`);
            return;
          }
          if (msg.workspaces !== undefined && !hasConnId) {
            console.error("[sync] 已拒绝缺少 connId 的工作区 sync_config 更新");
            return;
          }
          if (hasVer && rawVer < knownVer) {
            console.error(`[sync] 已拒绝过期版本 sync_config (v=${rawVer}, active=${knownVer})`);
            return;
          }
          if (msg.workspaces !== undefined && !hasVer && knownVer > 0) {
            console.error("[sync] 已拒绝缺少 workspacesVersion 的工作区 sync_config 更新");
            return;
          }
        }

        const hasMode = msg.mode !== undefined;
        const validMode = msg.mode === "auto" || msg.mode === "readonly" || msg.mode === "bypass";
        const requestedMode = validMode ? msg.mode : null;
        if (hasMode && !validMode) {
          console.error(`[sync] 已拒绝无效 mode '${String(msg.mode)}'，切至 readonly`);
          state.mode = "readonly";
          session.lastMode = "readonly";
          hub.revokeTaskGrant("", "invalid_mode");
          abortActiveOps((e) => e.sessionId === session.id && !e.waitingForReady && isMutatingOrExecTool(e.name, e.args), "invalid_mode");
        }

        const hasOcr = msg.ocrMode === "off" || msg.ocrMode === "win_ocr";
        const requestedOcr = hasOcr
          ? localAuthOpts.disableHostCommands && msg.ocrMode === "win_ocr"
            ? "off"
            : msg.ocrMode
          : null;
        if (hasOcr && localAuthOpts.disableHostCommands && msg.ocrMode === "win_ocr") {
          console.error("[sync] 已忽略远程 win_ocr 启用请求：本机已禁用宿主命令 (disableHostCommands=true)");
        }

        const hasWorkspaces = msg.workspaces !== undefined;
        if (hasWorkspaces && !Array.isArray(msg.workspaces)) {
          console.error("[sync] 收到无效的非数组 workspaces 配置，进入 fail-closed 锁定状态");
          session.ready = false;
          session.applying = false;
          session.applyFailed = true;
          session.applySeq++;
          session.policyEpoch++;
          session.syncInFlightPromise = null;
          state.workspaces = [];
          state.mode = "readonly";
          hub.revokeTaskGrant("", "invalid_workspaces_sync");
          invalidateRealRootsCache();
          clearContextRetryTimer();
          contextScanSeq++;
          abortActiveOps((e) => e.sessionId === session.id, "invalid_workspaces_sync");
          return;
        }

        const rawWsSig = hasWorkspaces ? JSON.stringify(msg.workspaces) : null;
        const hasDomainPolicy = Boolean(msg.domainPolicy && typeof msg.domainPolicy === "object");
        const rawDomSig = hasDomainPolicy ? JSON.stringify(msg.domainPolicy) : null;

        const saveRotatedCfgIfNeeded = async () => {
          let configDirty = false;
          if (msg.gatewayToken && msg.gatewayToken !== cfg.gatewayToken) {
            cfg.gatewayToken = msg.gatewayToken;
            configDirty = true;
            console.log("[sync] 已收到网关轮换的新 gatewayToken 并写入本地配置");
          }
          if (typeof msg.deviceName === "string" && msg.deviceName.trim() && msg.deviceName.trim() !== cfg.name) {
            cfg.name = msg.deviceName.trim();
            configDirty = true;
            console.log(`[sync] 已收到网关更新的设备名称 (${cfg.name}) 并写入本地配置`);
          }
          if (configDirty) {
            await saveConfig(cfgPath, { ...cfg, ...preservedLocalCfg });
          }
        };

        const hasStopField = Boolean(msg.automationStop && typeof msg.automationStop === "object");
        const stopChanged = hasStopField
          ? applyAutomationStop(msg.automationStop, ws, session, hasConnId ? msg.connId : "")
          : false;

        // Fast path: identical duplicate sync_config must NOT abort in-flight ops or trigger redundant context sync.
        if (
          !stopChanged &&
          session.ready &&
          !session.applying &&
          !session.applyFailed &&
          (!hasMode || (validMode && (requestedMode === state.mode || automationStopState.active))) &&
          (!hasOcr || requestedOcr === state.ocrMode) &&
          (!hasWorkspaces || rawWsSig === session.lastRawWorkspacesSig) &&
          (!hasDomainPolicy || automationStopState.active || (rawDomSig === session.lastDomainPolicySig && !session.domainApplyFailed))
        ) {
          if (hasConnId && !session.connId) session.connId = msg.connId;
          if (hasVer && rawVer > session.workspacesVersion) session.workspacesVersion = rawVer;
          await saveRotatedCfgIfNeeded();
          return;
        }

        // Tighten mode=readonly synchronously BEFORE any async narrowing/domain work.
        if ((automationStopState.active || requestedMode === "readonly") && state.mode !== "readonly") {
          state.mode = "readonly";
          session.lastMode = "readonly";
          hub.revokeTaskGrant("", automationStopState.active ? "automation_stopped" : "mode_readonly");
          abortActiveOps(
            (e) => e.sessionId === session.id && !e.waitingForReady && isMutatingOrExecTool(e.name, e.args),
            automationStopState.active ? "automation_stopped" : "mode_readonly"
          );
        } else if (requestedMode === "readonly") {
          hub.revokeTaskGrant("", "mode_readonly");
        } else if (hasMode && validMode && !automationStopState.active && requestedMode !== state.mode) {
          hub.revokeTaskGrant("", "mode_changed");
        }

        if (hasOcr) {
          if (requestedOcr !== state.ocrMode) {
            hub.revokeTaskGrant("", "ocr_mode_changed");
          }
          state.ocrMode = requestedOcr;
          hub.setOcrMode(requestedOcr);
        }

        const wsScopeChanged = hasWorkspaces && (!session.ready || session.applyFailed || rawWsSig !== session.lastRawWorkspacesSig);
        if (wsScopeChanged) {
          hub.revokeTaskGrant("", "workspace_scope_changing");
          const nextConnId = hasConnId ? msg.connId : session.connId;
          const nextVer = hasVer ? rawVer : session.workspacesVersion;
          const wasReady = session.ready;
          const myApplySeq = ++session.applySeq;
          session.pendingConnId = nextConnId;
          session.pendingVersion = nextVer;
          session.applying = true;
          session.applyFailed = false;
          session.ready = false;
          session.policyEpoch++;
          const targetEpoch = session.policyEpoch;
          // Clear usable workspaces while narrowing is in flight so zero ops can run on stale scope.
          state.workspaces = [];
          invalidateRealRootsCache();
          clearContextRetryTimer();
          contextScanSeq++;
          if (wasReady) {
            abortActiveOps((e) => e.sessionId === session.id && !e.waitingForReady, "workspace_scope_changing");
          }

          const applyTask = (async () => {
            let narrowed;
            try {
              narrowed = await narrowWorkspacesFn(
                msg.workspaces,
                localCeilingEntries,
                resolveRealCanonical
              );
            } catch (err) {
              if (stopped || ws !== activeWs || session !== activeSession || session.closed || myApplySeq !== session.applySeq) {
                return;
              }
              console.error(`[sync] 工作区收窄异常，进入 fail-closed 状态: ${err?.message || err}`);
              state.workspaces = [];
              session.ready = false;
              session.applying = false;
              session.applyFailed = true;
              session.policyEpoch++;
              hub.revokeTaskGrant("", "workspaces_apply_failed");
              invalidateRealRootsCache();
              abortActiveOps((e) => e.sessionId === session.id, "workspaces_apply_failed");
              return;
            }

            // Discard stale async narrowing if socket rotated, disconnected, or a newer sync_config arrived.
            if (stopped || ws !== activeWs || session !== activeSession || session.closed || myApplySeq !== session.applySeq) {
              return;
            }
            if (!narrowed || !narrowed.valid) {
              console.error("[sync] 工作区收窄校验失败，进入 fail-closed 状态");
              state.workspaces = [];
              session.ready = false;
              session.applying = false;
              session.applyFailed = true;
              session.policyEpoch++;
              hub.revokeTaskGrant("", "workspaces_apply_failed");
              invalidateRealRootsCache();
              abortActiveOps((e) => e.sessionId === session.id, "workspaces_apply_failed");
              return;
            }

            if (hasDomainPolicy && !automationStopState.active) {
              const keepGoing = await applyDomainPolicyUpdate(msg.domainPolicy, rawDomSig, myApplySeq);
              if (!keepGoing) return;
            }

            for (const rej of narrowed.rejected || []) {
              console.error(`[sync] 已拒绝越界或无效远程工作区 (#${rej.index} ${rej.path || ""}): ${rej.reason}`);
            }
            if (narrowed.clampedCount > 0) {
              console.log(`[sync] 已按本机上限钳制 ${narrowed.clampedCount} 项远程工作区只读/写入限制`);
            }

            const nextWsSig = JSON.stringify(narrowed.entries);
            state.workspaces = narrowed.entries;
            if (automationStopState.active) {
              state.mode = "readonly";
            } else if (requestedMode !== null) {
              state.mode = requestedMode;
            }
            invalidateRealRootsCache();
            session.connId = nextConnId;
            session.workspacesVersion = nextVer;
            session.lastRawWorkspacesSig = rawWsSig;
            session.lastWorkspacesSig = nextWsSig;
            session.lastMode = state.mode;
            session.ready = true;
            session.applying = false;
            session.applyFailed = false;
            if (session.syncInFlightPromise === applyTask) session.syncInFlightPromise = null;
            if (session.resolveReady) {
              session.resolveReady();
              session.resolveReady = null;
            }
            void enqueueRecovery(session, targetEpoch);
            if (!automationStopState.active) {
              contextRetryAttempt = 0;
              clearContextRetryTimer();
              void refreshInitialContext(ws, {
                force: true,
                session,
                expectedConnId: nextConnId,
                expectedWorkspacesVersion: nextVer,
                expectedPolicyEpoch: targetEpoch,
              });
            }
            loadedTools?.onWorkspacesUpdated(state.workspaces);
          })();
          session.syncInFlightPromise = applyTask;
          await applyTask;
          if (stopped || ws !== activeWs || session !== activeSession || session.closed || myApplySeq !== session.applySeq) {
            return;
          }
          await saveRotatedCfgIfNeeded();
          return;
        }

        // Non-workspace policy update (mode / domainPolicy / token / deviceName)
        if (automationStopState.active) {
          state.mode = "readonly";
          session.lastMode = "readonly";
        } else if (requestedMode !== null && !session.applying && !session.applyFailed) {
          state.mode = requestedMode;
          session.lastMode = requestedMode;
        }
        if (hasDomainPolicy && !automationStopState.active) {
          const keepGoing = await applyDomainPolicyUpdate(msg.domainPolicy, rawDomSig);
          if (!keepGoing) return;
        }
        await saveRotatedCfgIfNeeded();
      };

      const handleToolCallMessage = async (msg) => {
        if (automationStopState.active) {
          safeWsSend(ws, {
            type: "tool_result",
            id: msg.id,
            ok: false,
            text: "Error: [AUTOMATION STOPPED] Local client stop lock is active; refusing tool execution.",
            meta: { reason: "automation_stopped" },
          });
          return;
        }
        const receivedAtMonoMs = performance.now();
        const hasTaskGrantContext =
          Object.prototype.hasOwnProperty.call(msg, "taskGrantContext") && msg.taskGrantContext !== undefined;
        const candidateGrantObj =
          hasTaskGrantContext &&
          msg.taskGrantContext &&
          typeof msg.taskGrantContext === "object" &&
          !Array.isArray(msg.taskGrantContext)
            ? msg.taskGrantContext
            : null;
        const candidateGrantId =
          candidateGrantObj && typeof candidateGrantObj.id === "string" && APPROVAL_ID_RE.test(candidateGrantObj.id)
            ? candidateGrantObj.id
            : "";
        const candidateGrantSeq =
          candidateGrantObj && typeof candidateGrantObj.seq === "number" && Number.isSafeInteger(candidateGrantObj.seq)
            ? candidateGrantObj.seq
            : null;
        const ac = new AbortController();
        const ctrlEntry = {
          ac,
          sessionId: session.id,
          policyEpoch: null,
          waitingForReady: true,
          name: msg.name,
          args: msg.args,
          taskGrantId: candidateGrantId,
          taskGrantSeq: candidateGrantSeq,
          receivedAtMonoMs,
        };
        activeControllers.set(msg.id, ctrlEntry);
        try {
          // ALL tools (reads, writes, commands, external MCP) wait for the current connection's policy to be ready.
          const waitDeadline = Date.now() + 5000;
          if (!session.ready && !session.applyFailed && !session.closed) {
            await waitWithAbort(session.readyPromise, ac.signal, Math.max(1, waitDeadline - Date.now()));
          }
          while (session.applying && session.syncInFlightPromise && !session.closed && !ac.signal.aborted) {
            const remain = waitDeadline - Date.now();
            if (remain <= 0) break;
            await waitWithAbort(session.syncInFlightPromise, ac.signal, remain);
          }
          if (!isSessionUsable(session)) {
            if (!ac.signal.aborted && activeWs === ws && !stopped) {
              safeWsSend(ws, {
                type: "tool_result",
                id: msg.id,
                ok: false,
                text: "Error: Policy or workspaces configuration is not ready or failed to apply; refusing tool call.",
                meta: { reason: "policy_not_ready" },
              });
            }
            return;
          }
          const opEpoch = session.policyEpoch;
          ctrlEntry.policyEpoch = opEpoch;
          ctrlEntry.waitingForReady = false;

          if (isMutatingFileToolCall(msg.name, msg.args) && pendingRecoveryPromise) {
            await waitWithAbort(pendingRecoveryPromise, ac.signal);
          }
          if (!isSessionUsable(session) || automationStopState.active || session.policyEpoch !== opEpoch || ac.signal.aborted) {
            if (!ac.signal.aborted && activeWs === ws && !stopped) {
              safeWsSend(ws, {
                type: "tool_result",
                id: msg.id,
                ok: false,
                text: automationStopState.active
                  ? "Error: [AUTOMATION STOPPED] Local client stop lock is active; refusing tool execution."
                  : "Error: Policy or connection state changed; refusing tool call.",
                meta: { reason: automationStopState.active ? "automation_stopped" : "policy_changed" },
              });
            }
            return;
          }

          const trustedApprovalContext =
            msg.approvalContext && typeof msg.approvalContext === "object" && !Array.isArray(msg.approvalContext)
              ? msg.approvalContext
              : undefined;
          let res;
          if (hasTaskGrantContext && candidateGrantId && hub.isTaskGrantRevoked(candidateGrantId)) {
            res = {
              ok: false,
              text: "Error: Task grant was revoked before execution.",
              meta: { reason: "task_grant_revoked" },
            };
          } else if (hub.hasTool(msg.name)) {
            if (session.domainApplyFailed) {
              res = {
                ok: false,
                text: "Error: Browser domain policy failed to apply; refusing external MCP tool call.",
                meta: { reason: "domain_policy_failed" },
              };
            } else {
              res = await hub.callTool(msg.name, msg.args || {}, {
                signal: ac.signal,
                getLiveState: makeLiveStateGetter(session, opEpoch, ac),
                ...(trustedApprovalContext ? { approvalContext: trustedApprovalContext, receivedAtMonoMs } : {}),
                ...(hasTaskGrantContext
                  ? {
                      taskGrantContext: msg.taskGrantContext,
                      connSessionId: String(session.id),
                      policyEpoch: opEpoch,
                      receivedAtMonoMs,
                    }
                  : {}),
              });
            }
          } else if (hasTaskGrantContext) {
            res = {
              ok: false,
              text: "Error: taskGrantContext is not supported for built-in tools.",
              meta: { reason: "task_grant_forbidden" },
            };
          } else {
            const tm = await getToolsModule();
            if (!isSessionUsable(session) || automationStopState.active || session.policyEpoch !== opEpoch || ac.signal.aborted) {
              res = {
                ok: false,
                text: automationStopState.active
                  ? "Error: [AUTOMATION STOPPED] Local client stop lock is active; operation cancelled."
                  : "Error: Policy or connection state changed; operation cancelled.",
              };
            } else if (state.mode === "readonly" && isMutatingFileToolCall(msg.name, msg.args)) {
              res = {
                ok: false,
                text: "Error: [READ-ONLY LOCKED] Gateway is in readonly mode; file mutations are disabled.",
              };
            } else {
              res = await tm.executeTool(msg.name, msg.args || {}, {
                ...state,
                workspaces: state.workspaces,
                localWorkspaces: localCeilingClean,
                disableHostCommands: localAuthOpts.disableHostCommands,
                allowProjectDiagnostics: effectiveAllowProjectDiagnostics,
                windowsSyntaxCheck,
                preflightEdits,
                mcpHubConfiguredServersCount: hub.rawServers.size,
                getLiveState: makeLiveStateGetter(session, opEpoch, ac),
                signal: ac.signal,
              });
            }
          }
          if (!ac.signal.aborted && isSessionUsable(session) && session.policyEpoch === opEpoch) {
            safeWsSend(ws, {
              type: "tool_result",
              id: msg.id,
              ok: res.ok,
              text: res.text,
              content: Array.isArray(res.content) ? res.content : undefined,
              meta: res.meta || {},
            });
            if (res?.ok && isMutatingFileToolCall(msg.name, msg.args)) {
              const touchedPaths = [
                msg.args?.path,
                ...(Array.isArray(msg.args?.files) ? msg.args.files.map((f) => f?.path) : []),
                res?.meta?.filePath,
                ...(Array.isArray(res?.meta?.files) ? res.meta.files.map((f) => f?.filePath) : []),
              ];
              if (touchedPaths.some((p) => isContextRelevantPath(p))) {
                scheduleContextRefresh(ws, session, opEpoch);
              }
            }
          } else if (
            ac.signal.aborted &&
            activeWs === ws &&
            !stopped &&
            res?.meta &&
            (msg.name === "edit_file" || msg.name === "edit_files_batch")
          ) {
            safeWsSend(ws, {
              type: "tool_cancel_outcome",
              id: msg.id,
              name: msg.name,
              ok: Boolean(res.ok),
              text: res.text,
              meta: res.meta,
            });
          }
        } catch (err) {
          if (!ac.signal.aborted && activeWs === ws && !stopped && activeSession === session) {
            safeWsSend(ws, {
              type: "tool_result",
              id: msg.id,
              ok: false,
              text: `Error: ${err.message}`,
              meta: err?.meta || {},
            });
          } else if (
            ac.signal.aborted &&
            activeWs === ws &&
            !stopped &&
            err?.meta &&
            (msg.name === "edit_file" || msg.name === "edit_files_batch")
          ) {
            safeWsSend(ws, {
              type: "tool_cancel_outcome",
              id: msg.id,
              name: msg.name,
              ok: false,
              text: `Error: ${err.message}`,
              meta: err.meta,
            });
          }
        } finally {
          activeControllers.delete(msg.id);
        }
      };

      if (msg.type === "sync_config") {
        await applySyncConfig(msg);
        return;
      }

      if (msg.type === "task_grant_revoke") {
        const revokeId = typeof msg.id === "string" ? msg.id : "";
        if (!APPROVAL_ID_RE.test(revokeId)) {
          return;
        }
        hub.revokeTaskGrant(revokeId, "task_grant_revoked");
        abortActiveOps((e) => e.sessionId === session.id && e.taskGrantId === revokeId, "task_grant_revoked");
        return;
      }

      if (msg.type === "tool_cancel" && msg.id) {
        const entry = activeControllers.get(msg.id);
        if (entry?.taskGrantId && (entry.taskGrantSeq === 0 || hub.isProjectTestTool(entry.name))) {
          hub.revokeTaskGrant(entry.taskGrantId, "tool_cancel");
        }
        if (entry?.ac) {
          try {
            entry.ac.abort(new Error("Cancelled by tool_cancel"));
          } catch {}
        }
        return;
      }

      if (msg.type === "automation_stop") {
        applyAutomationStop(
          { active: true, epoch: msg.epoch, stoppedAt: msg.stoppedAt, reason: msg.reason },
          ws,
          session,
          typeof msg.connId === "string" ? msg.connId : ""
        );
        return;
      }

      if (
        (msg.type === "hub_upsert_server" || msg.type === "hub_delete_server" || msg.type === "hub_reload_server") &&
        msg.id
      ) {
        if (automationStopState.active) {
          safeWsSend(ws, {
            type: "tool_result",
            id: msg.id,
            ok: false,
            text: "Error: [AUTOMATION STOPPED] External MCP changes are blocked while automation is stopped.",
            meta: { status: 409 },
          });
          return;
        }
        if (!isSessionUsable(session) || session.domainApplyFailed) {
          safeWsSend(ws, {
            type: "tool_result",
            id: msg.id,
            ok: false,
            text: "设备策略或工作区配置尚未就绪（或应用失败），已拒绝外部 MCP 管理操作。",
            meta: { status: 503 },
          });
          return;
        }
        if (state.mode === "readonly") {
          safeWsSend(ws, {
            type: "tool_result",
            id: msg.id,
            ok: false,
            text: "设备当前处于只读模式 (readonly)，已禁止修改或重载外部 MCP 配置。",
            meta: { status: 403 },
          });
          return;
        }
        const opEpoch = session.policyEpoch;
        try {
          let res;
          if (msg.type === "hub_upsert_server") {
            res = await hub.upsertServer(msg.serverId, msg.config || {}, { remote: true });
          } else if (msg.type === "hub_delete_server") {
            res = await hub.deleteServer(msg.serverId, { remote: true });
          } else {
            res = await hub.reloadServer(msg.serverId || "", { remote: true });
          }
          if (!isSessionUsable(session) || session.policyEpoch !== opEpoch) {
            return;
          }
          if (res?.ok) {
            await safeWsSend(ws, buildHubSyncPayload(), { compress: false });
          }
          safeWsSend(ws, {
            type: "tool_result",
            id: msg.id,
            ok: Boolean(res?.ok),
            text: res?.error || "ok",
            meta: res || {},
          });
        } catch (err) {
          if (isSessionUsable(session) && session.policyEpoch === opEpoch) {
            safeWsSend(ws, {
              type: "tool_result",
              id: msg.id,
              ok: false,
              text: `Error: ${err?.message || "Hub operation failed"}`,
              meta: { status: 500 },
            });
          }
        }
        return;
      }

      if (msg.type === "tool_call" && msg.id) {
        await handleToolCallMessage(msg);
      }
    });

    ws.addEventListener("close", (ev) => scheduleReconnect(`code=${ev.code}`, ev.code, false));
    ws.addEventListener("error", () => {});
  }

  const startControlPipe = async () => {
    const pipePath = getControlPipePath(stateDir);
    if (process.platform !== "win32") {
      await fs.unlink(pipePath).catch(() => {});
    }
    pipeServer = net.createServer((socket) => {
      let buf = "";
      socket.on("error", () => {});
      socket.on("data", (chunk) => {
        buf += chunk.toString("utf-8");
        if (buf.length > 8192) {
          socket.destroy();
          return;
        }
        const nl = buf.indexOf("\n");
        if (nl < 0) return;
        const line = buf.slice(0, nl).trim();
        buf = buf.slice(nl + 1);
        let req;
        try {
          req = JSON.parse(line);
        } catch {
          socket.end(`${JSON.stringify({ ok: false, error: "invalid json" })}\n`);
          return;
        }
        if (req?.cmd === "status") {
          const isOpen = activeWs && activeWs.readyState === WebSocket.OPEN;
          const externalToolsCount = hub.getExposedSchemas().length;
          const statusSnapshot = {
            ok: true,
            pid: process.pid,
            deviceId: cfg.deviceId,
            name: cfg.name,
            connected: Boolean(isOpen),
            mode: state.mode,
            automationStopped: Boolean(automationStopState.active),
            automationStopEpoch: automationStopState.epoch,
          };
          getProtocolModule().then(
            ({ TOOLS_SCHEMA }) => {
              if (socket.destroyed || socket.writableEnded) return;
              socket.end(
                `${JSON.stringify({
                  ...statusSnapshot,
                  toolsCount: externalToolsCount + TOOLS_SCHEMA.length,
                })}\n`
              );
            },
            (err) => {
              _protocolModPromise = null;
              if (socket.destroyed || socket.writableEnded) return;
              socket.end(
                `${JSON.stringify({
                  ok: false,
                  error: `failed to load protocol schema: ${err?.message || String(err)}`,
                })}\n`
              );
            }
          );
          return;
        }
        if (req?.cmd === "automation-resume" || req?.cmd === "resume" || req?.cmd === "unlock") {
          socket.end(`${JSON.stringify({ ok: false, error: "unauthorized: cannot unlock automation via control pipe" })}\n`);
          return;
        }
        if (req?.cmd === "stop") {
          socket.end(`${JSON.stringify({ ok: true, stopping: true })}\n`, async () => {
            try {
              if (stopImpl) await stopImpl();
            } catch {}
            if (cliOptions === null) {
              process.exit(0);
            }
          });
          return;
        }
        socket.end(`${JSON.stringify({ ok: false, error: "unknown cmd" })}\n`);
      });
    });
    await new Promise((resolve) => {
      const onStartupError = (err) => {
        console.error(`[control-pipe] 监听失败 (${pipePath}): ${err.message}`);
        const failedSrv = pipeServer;
        pipeServer = null;
        failedSrv?.off("listening", onListening);
        try {
          failedSrv?.close();
        } catch {}
        resolve();
      };
      const onListening = () => {
        pipeServer?.off("error", onStartupError);
        pipeServer?.on("error", (err) => {
          console.error(`[control-pipe] 运行时错误 (${pipePath}): ${err.message}`);
        });
        resolve();
      };
      pipeServer.once("error", onStartupError);
      pipeServer.once("listening", onListening);
      try {
        pipeServer.listen(pipePath);
      } catch (err) {
        pipeServer?.off("listening", onListening);
        pipeServer?.off("error", onStartupError);
        onStartupError(err);
      }
    });
    pipeServer?.unref?.();
  };

  const enableControlPipe = cliOptions === null || cliOptions?.enableControlPipe === true;
  if (enableControlPipe) {
    await startControlPipe();
  }

  connect();

  return {
    cfg,
    state,
    hub,
    pipePath: enableControlPipe ? getControlPipePath(stateDir) : "",
    stop: stopImpl,
  };
}

// Run when invoked directly via CLI
if (process.argv[1] && pathToFileURL(path.resolve(process.argv[1])).href.toLowerCase() === import.meta.url.toLowerCase()) {
  runClient()
    .then((handle) => {
      let shuttingDown = false;
      const shutdown = async () => {
        if (shuttingDown) return;
        shuttingDown = true;
        await handle.stop().catch(() => {});
        process.exit(0);
      };
      process.on("SIGINT", shutdown);
      process.on("SIGTERM", shutdown);
    })
    .catch((err) => {
      console.error("[fatal]", err.message);
      process.exit(1);
    });
}
