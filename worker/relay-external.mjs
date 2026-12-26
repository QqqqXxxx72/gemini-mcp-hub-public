// External MCP tool/server sanitization, shared execution policy validation,
// hub_search / hub_call dispatch, and server/tool CRUD helpers for RelayHub.

import { DEFAULT_GATEWAY_MODE, isUnsafeBrowserCode, requiresMandatoryApproval, validBrowserCode } from "../shared/operation-policy.mjs";
import { CATALOG_TOOLS_SCHEMA, TOOLS_SCHEMA } from "../shared/protocol.mjs";
import { redactSensitiveText } from "../shared/sensitive.mjs";
import { sha256Base64Url } from "./crypto.mjs";
import { failRes, mcpText } from "./http-util.mjs";
import {
  APPROVAL_TTL_MS,
  buildExternalApprovalDisplay,
  canonicalJson,
  cloneJsonValue,
} from "./relay-approval.mjs";
import {
  buildProjectTaskSummary,
  clearLiveKeysForServer,
  dropPendingTaskGrantsByServer,
  dropPendingTaskGrantsByTool,
  findForbiddenContextParam,
  getProjectTaskMountBinding,
  isProjectTaskName,
  isProjectTaskScope,
  isProjectTaskServer,
  isProjectTestServer,
  isSameProjectTaskMount,
  isValidProjectTestOriginalName,
  normalizeProjectScope,
  observeSessionDiscovery,
  parseProjectTaskArgs,
  prepareOrExecuteTaskGrantRepeat,
  revokeTaskGrant,
} from "./relay-task-grant.mjs";

export const BUILTIN_TOOL_NAMES = new Set([
  ...TOOLS_SCHEMA.map((t) => t.name),
  ...CATALOG_TOOLS_SCHEMA.map((t) => t.name),
]);

const DEFAULT_ESCALATE_MS = 38000;
const MAX_CATALOG_SEARCH_BYTES = 48 * 1024;
const MAX_EXTERNAL_TOOLS = 100;
const MAX_EXTERNAL_SERVERS = 64;
const SERVER_ID_RE = /^[a-zA-Z0-9_-]{1,48}$/;
const EGO_TASK_ID_RE = /^ego_[0-9a-f]{24}$/;

export function fallbackOriginalName(exposedName, explicitOrig = "") {
  const clean = typeof explicitOrig === "string" ? explicitOrig.trim() : "";
  if (clean) return clean;
  const s = String(exposedName || "");
  const idx = s.lastIndexOf("__");
  return idx >= 0 ? s.slice(idx + 2) : s;
}

export function sanitizeExternalTools(rawTools) {
  if (!Array.isArray(rawTools)) return [];
  const seen = new Set();
  const out = [];
  for (const item of rawTools) {
    if (out.length >= MAX_EXTERNAL_TOOLS) break;
    if (!item || typeof item !== "object" || Array.isArray(item)) continue;
    const name = typeof item.name === "string" ? item.name.trim() : "";
    if (!name || name.length > 128 || BUILTIN_TOOL_NAMES.has(name) || seen.has(name)) continue;
    if (!item.inputSchema || typeof item.inputSchema !== "object" || Array.isArray(item.inputSchema)) continue;
    seen.add(name);
    const clean = {
      name,
      description: typeof item.description === "string" ? item.description : "",
      inputSchema: item.inputSchema,
    };
    if (item.annotations && typeof item.annotations === "object" && !Array.isArray(item.annotations)) {
      clean.annotations = item.annotations;
    }
    out.push(clean);
  }
  return out;
}

export function sanitizeExternalPolicies(rawPolicies) {
  if (!rawPolicies || typeof rawPolicies !== "object" || Array.isArray(rawPolicies)) return {};
  const out = {};
  let count = 0;
  for (const [rawName, val] of Object.entries(rawPolicies)) {
    if (count >= MAX_EXTERNAL_TOOLS) break;
    const name = String(rawName || "").trim();
    if (!name || name.length > 128 || BUILTIN_TOOL_NAMES.has(name)) continue;
    if (!val || typeof val !== "object" || Array.isArray(val)) continue;
    const engine =
      val.engine === "ego" || val.engine === "playwright" || val.engine === "project_test"
        ? val.engine
        : "external";
    const isProjectTest = engine === "project_test";
    const approvalPolicy =
      val.approvalPolicy === "always" || val.approvalPolicy === "auto" || val.approvalPolicy === "bypass"
        ? val.approvalPolicy
        : (engine === "ego" || isProjectTest ? "always" : (val.requireApproval ? "auto" : "bypass"));
    const rawOriginalName = typeof val.originalName === "string" ? val.originalName.trim() : "";
    const isProjectTask = isProjectTest && isProjectTaskName(fallbackOriginalName(name, rawOriginalName));
    const mandatoryApproval = requiresMandatoryApproval({
      engine,
      originalName: fallbackOriginalName(name, rawOriginalName),
      approvalPolicy,
      mandatoryApproval: val.mandatoryApproval === true,
    });
    const noBatch = Boolean(val.noBatch) || mandatoryApproval;
    const redactArgs = isProjectTest ? isProjectTask : (Boolean(val.redactArgs) || engine === "ego");
    const effApprovalPolicy = engine === "ego" || isProjectTest ? "always" : approvalPolicy;
    const projectScope = isProjectTest ? normalizeProjectScope(val.projectScope) : "";
    // taskGrantKey is kept strictly in RAM via syncLiveTaskGrantKeys and NEVER persisted to SQLite kv.
    out[name] = {
      requireApproval: Boolean(val.requireApproval) || mandatoryApproval,
      mandatoryApproval,
      approvalPolicy: effApprovalPolicy,
      engine,
      originalName: rawOriginalName.slice(0, 128),
      redactArgs,
      noBatch,
      ...(isProjectTest ? { projectScope } : {}),
      timeoutSec: Math.max(10, Math.min(Number(val.timeoutSec || 90) || 90, 300)),
      serverId: typeof val.serverId === "string" ? val.serverId.slice(0, 64) : "hub",
    };
    count++;
  }
  return out;
}

export function getEffectiveExternalPolicy(hub, name, cachedPolicies = null, cachedModes = null) {
  const extPolicies = cachedPolicies || hub._getKv("externalPolicies", {});
  const base = extPolicies && typeof extPolicies === "object" ? extPolicies[name] || null : null;
  if (!base) return null;
  const overrides = cachedModes || hub._getKv("externalToolModes", {});
  const ov = overrides && typeof overrides === "object" ? overrides[name] : null;
  const mandatoryApproval = requiresMandatoryApproval({
    engine: base.engine,
    originalName: fallbackOriginalName(name, base.originalName),
    approvalPolicy: base.approvalPolicy,
    mandatoryApproval: base.mandatoryApproval === true,
  });
  const defaultMode = mandatoryApproval || base.requireApproval ? "approval" : "allow";
  let mode = ov === "disabled" || ov === "approval" || ov === "allow" ? ov : defaultMode;
  // Non-downgradeable human authorization: mandatoryApproval tools can NEVER be downgraded to 'allow'.
  if (mandatoryApproval && mode === "allow") {
    mode = "approval";
  }
  return {
    ...base,
    mandatoryApproval,
    noBatch: Boolean(base.noBatch) || mandatoryApproval,
    mode,
    defaultMode,
    disabled: mode === "disabled",
    requireApproval: mandatoryApproval || mode === "approval",
  };
}

export function getExternalToolListState(hub) {
  const extTools = hub._getKv("externalTools", []);
  if (!Array.isArray(extTools)) return [];
  const { policies, modes } = hub._getExtMaps();
  return extTools.map((t) => {
    const eff = getEffectiveExternalPolicy(hub, t.name, policies, modes);
    return {
      name: t.name,
      serverId: eff?.serverId || "hub",
      engine: eff?.engine || "external",
      originalName: eff?.originalName || "",
      approvalPolicy: eff?.approvalPolicy || "bypass",
      mode: eff?.mode || "allow",
      defaultMode: eff?.defaultMode || "allow",
      mandatoryApproval: Boolean(eff?.mandatoryApproval),
      noBatch: Boolean(eff?.noBatch),
    };
  });
}

export function sanitizeConfiguredServers(rawList) {
  if (!Array.isArray(rawList)) return [];
  const out = [];
  const seen = new Set();
  for (const s of rawList) {
    if (out.length >= MAX_EXTERNAL_SERVERS) break;
    if (!s || typeof s !== "object" || Array.isArray(s)) continue;
    const id = typeof s.serverId === "string" ? s.serverId.trim() : "";
    if (!SERVER_ID_RE.test(id) || seen.has(id)) continue;
    seen.add(id);
    const builtinEngine =
      s.builtinEngine === "ego" || s.builtinEngine === "playwright" || s.builtinEngine === "project_test"
        ? s.builtinEngine
        : "";
    const isProjectTest = builtinEngine === "project_test";
    const tr = isProjectTest
      ? "builtin_test"
      : (s.transport === "http" || s.transport === "sse" ? s.transport : "stdio");
    const st = s.status === "running" || s.status === "disabled" ? s.status : "error";
    const hideLocalCmd = builtinEngine === "ego" || isProjectTest;
    out.push({
      serverId: id,
      enabled: s.enabled !== false,
      transport: tr,
      isBuiltinBrowser: Boolean(s.isBuiltinBrowser),
      builtinEngine,
      readOnlyConfig: Boolean(s.readOnlyConfig) || hideLocalCmd,
      ...(isProjectTest && s.allowTaskEdits === true ? { allowTaskEdits: true } : {}),
      command: tr === "stdio" && !hideLocalCmd ? String(s.command || "").slice(0, 512) : "",
      args:
        tr === "stdio" && !hideLocalCmd && Array.isArray(s.args)
          ? s.args.slice(0, 64).map((a) => String(a ?? "").slice(0, 512))
          : [],
      cwd: tr === "stdio" && !hideLocalCmd ? String(s.cwd || "").slice(0, 512) : "",
      url: tr === "stdio" || isProjectTest ? "" : redactSensitiveText(String(s.url || "")).slice(0, 512),
      toolPrefix: typeof s.toolPrefix === "string" ? s.toolPrefix.slice(0, 64) : `${id}__`,
      timeoutSec: Math.max(10, Math.min(Number(s.timeoutSec || 90) || 90, 300)),
      approvalPolicy: isProjectTest
        ? "always"
        : (["bypass", "auto", "always"].includes(s.approvalPolicy) ? s.approvalPolicy : "bypass"),
      envKeys:
        hideLocalCmd
          ? []
          : (Array.isArray(s.envKeys) ? s.envKeys.slice(0, 64).map((k) => String(k).slice(0, 64)) : []),
      headerKeys:
        isProjectTest
          ? []
          : (Array.isArray(s.headerKeys) ? s.headerKeys.slice(0, 64).map((k) => String(k).slice(0, 64)) : []),
      status: st,
      error: st === "error" ? redactSensitiveText(String(s.error || "")).slice(0, 400) : "",
      warning: redactSensitiveText(String(s.warning || "")).slice(0, 400),
      toolCount: Math.max(0, Number(s.toolCount || 0) || 0),
    });
  }
  return out;
}

export function getExternalServerListState(hub) {
  const extTools = hub._getKv("externalTools", []);
  const configured = hub._getKv("configuredServers", []);
  const { policies, modes } = hub._getExtMaps();
  const srvModes = hub._getKv("externalServerModes", {});
  const map = new Map();
  const makeEntry = (base) => ({
    ...base,
    mode: srvModes && srvModes[base.serverId] === "catalog" ? "catalog" : "direct",
    totalTools: 0,
    activeTools: 0,
    disabledTools: 0,
    approvalTools: 0,
    mandatoryTools: 0,
  });

  if (Array.isArray(configured)) {
    for (const s of configured) {
      if (!s || !s.serverId) continue;
      map.set(s.serverId, makeEntry(s));
    }
  }

  if (Array.isArray(extTools)) {
    for (const t of extTools) {
      const eff = getEffectiveExternalPolicy(hub, t.name, policies, modes);
      const serverId = eff?.serverId || "hub";
      let rec = map.get(serverId);
      if (!rec) {
        rec = makeEntry({
          serverId,
          enabled: true,
          transport: "stdio",
          isBuiltinBrowser: false,
          command: "",
          args: [],
          cwd: "",
          url: "",
          toolPrefix: `${serverId}__`,
          timeoutSec: 90,
          approvalPolicy: "bypass",
          envKeys: [],
          headerKeys: [],
          status: "running",
          error: "",
          toolCount: 0,
        });
        map.set(serverId, rec);
      }
      rec.totalTools++;
      if (eff?.disabled) rec.disabledTools++;
      else {
        rec.activeTools++;
        if (eff?.requireApproval) rec.approvalTools++;
        if (eff?.mandatoryApproval) rec.mandatoryTools++;
      }
    }
  }
  return [...map.values()].sort((a, b) => a.serverId.localeCompare(b.serverId));
}

// Unified policy validator shared by _executeExternalTool (enqueue) and decideApproval (execution).
// On approval-time missing projectTaskConsent, returns rejectApproval: false so the pending row stays open.
export async function validateExternalExecutionPolicy(
  hub,
  name,
  args,
  policy,
  mode,
  isApproval = false,
  hasProjectTaskConsent = false,
  wantsTaskGrant = false,
  execPayload = null,
  argsMeta = null
) {
  const deny = (message, error = message, rejectApproval = true, status = 409) => ({
    ok: false,
    rejectApproval,
    status,
    message,
    error,
  });
  const origName = fallbackOriginalName(name, policy.originalName);
  const isProjectTest = (policy.engine || "external") === "project_test";
  const isProjectTask = isProjectTest && isProjectTaskName(origName);
  let effectiveArgs = args;
  let projectTaskSummary = null;
  let taskMount = null;
  let taskCfgFp = "";

  if (isProjectTest) {
    const srv = (hub._getKv("configuredServers", []) || []).find((s) => s?.serverId === policy.serverId);
    if (isProjectTask) {
      if (isApproval && !hasProjectTaskConsent) {
        return deny("", "Explicit projectTaskConsent: true is required to approve a project task edit.", false, 409);
      }
      if (mode !== "auto") {
        const msg =
          !isApproval && mode === "readonly"
            ? `Error: [READ-ONLY LOCKED] External tool '${name}' is blocked while gateway is in readonly mode.`
            : "Error: project_task is only allowed in auto mode.";
        return deny(msg, "project_task requires auto mode");
      }
      if (!hub._clientHasCap("project-task-v1")) {
        return deny("Error: Local client lacks required 'project-task-v1' capability.", "Client lacks project-task-v1 capability");
      }
      if (isApproval) {
        const curMount = getProjectTaskMountBinding(hub, policy, origName);
        const curCfgFp = await sha256Base64Url(canonicalJson(curMount));
        if (
          !parseProjectTaskArgs(execPayload.args, policy.projectScope) ||
          !isProjectTaskScope(policy.projectScope) ||
          !isProjectTaskServer(srv) ||
          execPayload.projectScope !== policy.projectScope ||
          !isSameProjectTaskMount(hub, execPayload.taskMount, policy, origName) ||
          !execPayload.taskCfgFp ||
          execPayload.taskCfgFp !== curCfgFp ||
          argsMeta?.taskCfgFp !== curCfgFp
        ) {
          return deny(
            `Error: project_task '${name}' scope, payload, or config changed before execution; re-submit.`,
            "project_task scope or config changed before execution"
          );
        }
      } else {
        if (!isProjectTaskScope(policy.projectScope) || !isProjectTaskServer(srv)) {
          return deny("Error: Invalid project_task configuration.");
        }
        const parsedTask = parseProjectTaskArgs(args, policy.projectScope);
        if (!parsedTask) return deny("Error: Invalid project_task arguments.");
        effectiveArgs = parsedTask;
        projectTaskSummary = buildProjectTaskSummary(parsedTask);
        taskMount = getProjectTaskMountBinding(hub, policy, origName);
        taskCfgFp = await sha256Base64Url(canonicalJson(taskMount));
      }
    } else if (isApproval) {
      const cleanCheck =
        execPayload.args && typeof execPayload.args === "object" && !Array.isArray(execPayload.args)
          ? Object.keys(execPayload.args).filter((k) => k !== "__approvalContext")
          : ["__invalid"];
      if (
        cleanCheck.length > 0 ||
        !isValidProjectTestOriginalName(origName) ||
        !normalizeProjectScope(policy.projectScope) ||
        execPayload.projectScope !== policy.projectScope ||
        !isProjectTestServer(srv)
      ) {
        return deny(
          `Error: project_test '${name}' scope or config changed before execution; re-submit.`,
          "project_test scope or config changed before execution"
        );
      }
    } else if (!isValidProjectTestOriginalName(origName) || !normalizeProjectScope(policy.projectScope) || !isProjectTestServer(srv)) {
      return deny("Error: Invalid project_test configuration.");
    }
  }

  if (!isApproval && mode === "readonly" && !hub._isReadOnlyTool(name)) {
    return deny(
      `Error: [READ-ONLY LOCKED] External tool '${name}' is blocked while gateway is in readonly mode.`,
      "Gateway is currently in readonly mode"
    );
  }

  const unsafe = isUnsafeBrowserCode(origName);
  if (unsafe) {
    if (isApproval) {
      if (mode !== "auto" || wantsTaskGrant || !validBrowserCode(execPayload.args, true)) {
        return deny("Error: Inline browser code requires single approval in auto mode.", "Invalid browser code approval");
      }
    } else if (mode !== "auto" || !validBrowserCode(effectiveArgs, true)) {
      return deny("Error: browser_run_code_unsafe requires auto mode and inline code only.");
    }
  }

  return { ok: true, unsafe, effectiveArgs, projectTaskSummary, taskMount, taskCfgFp };
}

export async function handleHubSearchTool(hub, args, opts, mCtx) {
  const query = String(args.query || "").trim().toLowerCase();
  const serverFilter = String(args.server_id || "").trim();
  const limit = Math.max(1, Math.min(Number(args.limit || 20) || 20, 50));
  const extTools = hub._getKv("externalTools", []);
  const { policies, modes } = hub._getExtMaps();
  const srvModes = hub._getKv("externalServerModes", {});
  const matches = [];
  let totalActive = 0;

  if (Array.isArray(extTools)) {
    for (const t of extTools) {
      const eff = getEffectiveExternalPolicy(hub, t.name, policies, modes);
      if (eff?.disabled) continue;
      const srvId = eff?.serverId || "hub";
      if (serverFilter && srvId !== serverFilter) continue;
      totalActive++;
      if (query) {
        const hay = `${t.name}\n${srvId}\n${t.description || ""}`.toLowerCase();
        if (!hay.includes(query)) continue;
      }
      if (matches.length < limit) {
        matches.push({
          name: t.name,
          server_id: srvId,
          server_mode: srvModes && srvModes[srvId] === "catalog" ? "catalog" : "direct",
          policy_mode: eff?.mode || "allow",
          description: t.description || "",
          inputSchema: t.inputSchema || { type: "object", properties: {} },
        });
      }
    }
  }

  let payload = JSON.stringify({ total_active: totalActive, returned: matches.length, tools: matches }, null, 2);
  while (payload.length > MAX_CATALOG_SEARCH_BYTES && matches.length > 1) {
    matches.pop();
    payload = JSON.stringify({ total_active: totalActive, returned: matches.length, truncated: true, tools: matches }, null, 2);
  }
  if (payload.length > MAX_CATALOG_SEARCH_BYTES) {
    payload = payload.slice(0, MAX_CATALOG_SEARCH_BYTES - 32) + "\n... [truncated]";
  }
  if (mCtx) {
    mCtx.outcome = "ok";
    if (typeof opts?.taskSessionId === "string" && opts.taskSessionId.trim()) {
      // Discovery needs no grant. An unavailable observer may count the
      // header, but must never assert validity or change the MCP result.
      try {
        mCtx.sessionDiscovery = await observeSessionDiscovery(hub, opts);
      } catch {
        mCtx.sessionDiscovery = { hasHeader: true, validated: false, firstUse: false };
      }
    }
  }
  return mcpText(payload);
}

export async function handleHubCallTool(hub, args, mode, opts, mCtx) {
  const bad1 = findForbiddenContextParam(args);
  if (bad1) {
    hub._setCtxReject(mCtx);
    return mcpText(`Error: Rejected forbidden reserved parameter '${bad1}'.`, true);
  }
  const targetTool = String(args.tool || "").trim();
  if (!targetTool || BUILTIN_TOOL_NAMES.has(targetTool)) {
    hub._setCtxReject(mCtx);
    return mcpText(`Error: '${targetTool || ""}' is not a valid external hub tool name.`, true);
  }
  const policy = getEffectiveExternalPolicy(hub, targetTool);
  if (!policy) {
    hub._setCtxReject(mCtx);
    return mcpText(`Error: Unknown external tool '${targetTool}'. Use hub_search to inspect available tools.`, true);
  }
  const targetArgs =
    args.arguments && typeof args.arguments === "object" && !Array.isArray(args.arguments)
      ? { ...args.arguments }
      : {};
  const bad2 = findForbiddenContextParam(targetArgs);
  if (bad2) {
    hub._setCtxReject(mCtx);
    return mcpText(`Error: Rejected forbidden reserved parameter '${bad2}'.`, true);
  }
  if (args.reason && !targetArgs.reason) targetArgs.reason = String(args.reason);
  if (args.approval_id && !targetArgs.approval_id) targetArgs.approval_id = String(args.approval_id);
  if (mode === "readonly") {
    const ro = hub._isWriteBlockedInReadonly(targetTool, targetArgs);
    if (ro.blocked) {
      hub._setCtxReject(mCtx);
      return mcpText(`Error: [READ-ONLY LOCKED] ${ro.reason}`, true);
    }
  }
  return await executeExternalTool(hub, targetTool, targetArgs, opts, mCtx);
}

export async function executeExternalTool(hub, name, args = {}, opts = {}, mCtx = null) {
  const rawArgsObj = args && typeof args === "object" && !Array.isArray(args) ? args : {};
  // Reject any model-forged reserved internal approval field explicitly.
  const bad = findForbiddenContextParam(rawArgsObj);
  if (bad) {
    hub._setCtxReject(mCtx);
    return mcpText(`Error: Rejected forbidden reserved parameter '${bad}'.`, true);
  }
  const sanitizedRawArgs = rawArgsObj;
  const policy = getEffectiveExternalPolicy(hub, name);
  if (policy) {
    const isProjectTest = policy.engine === "project_test";
    const origName = fallbackOriginalName(name, policy.originalName);
    const isProjectTask = isProjectTest && isProjectTaskName(origName);
    if (isProjectTask && mCtx) mCtx.risk = "elevated";
    if (policy.disabled) {
      hub._setCtxReject(mCtx);
      const msg = `Error: Tool '${name}' is currently disabled in Web Console. Switch it to 'approval' or 'allow' in Web Console to use it.`;
      hub._recordExternalToolAudit(name, isProjectTask ? {} : sanitizedRawArgs, policy, { ok: false, text: "Disabled in Web Console" }, 0);
      return mcpText(msg, true);
    }
    if (isProjectTest && !isProjectTask && Object.keys(sanitizedRawArgs).some((k) => k !== "approval_id")) {
      hub._setCtxReject(mCtx);
      return mcpText("Error: project_test tool accepts no arguments.", true);
    }
    if (isProjectTask && Object.prototype.hasOwnProperty.call(sanitizedRawArgs, "approval_id")) {
      if (Object.keys(sanitizedRawArgs).length !== 1 || !sanitizedRawArgs.approval_id) {
        hub._setCtxReject(mCtx);
        return mcpText("Error: project_task tool accepts no extra arguments with approval_id.", true);
      }
      return hub._checkExistingApproval(sanitizedRawArgs.approval_id, `Tool ${name}`, "external_tool", {
        toolName: name,
        taskId: "",
      }, mCtx);
    }
    if (sanitizedRawArgs.approval_id) {
      return hub._checkExistingApproval(sanitizedRawArgs.approval_id, `Tool ${name}`, "external_tool", {
        toolName: name,
        taskId: typeof sanitizedRawArgs.task_id === "string" ? sanitizedRawArgs.task_id : "",
      }, mCtx);
    }
    const mode = hub._getKv("mode", DEFAULT_GATEWAY_MODE);
    const policyCheck = await validateExternalExecutionPolicy(hub, name, sanitizedRawArgs, policy, mode, false);
    if (!policyCheck.ok) {
      hub._setCtxReject(mCtx);
      return mcpText(policyCheck.message, true);
    }
    const { effectiveArgs, projectTaskSummary, taskMount, taskCfgFp, unsafe } = policyCheck;
    const tgOut = unsafe ? null : await prepareOrExecuteTaskGrantRepeat(hub, name, effectiveArgs, policy, mode, opts);
    if (tgOut?.result) {
      if (mCtx) {
        mCtx.category = "grantReuse";
        mCtx.outcome = tgOut.outcome || "rejected";
      }
      return tgOut.result;
    }
    const pendingTaskGrant = tgOut?.pendingGrant || null;
    if (policy.mandatoryApproval || (mode === "auto" && policy.requireApproval)) {
      if (mCtx) mCtx.risk = "elevated";
      const isEgo = policy.engine === "ego";
      const taskId = typeof sanitizedRawArgs.task_id === "string" ? sanitizedRawArgs.task_id.trim() : "";
      if (isEgo && origName !== "task_create" && !EGO_TASK_ID_RE.test(taskId)) {
        hub._setCtxReject(mCtx);
        return mcpText(`Error: Ego tool '${name}' requires a valid host-assigned task_id.`, true);
      }
      const now = Date.now();
      const extDisplay = isProjectTask
        ? { displayArgs: {}, displayComplete: true, redactedDisplay: true, displayBytes: 2 }
        : buildExternalApprovalDisplay(sanitizedRawArgs, {
            isEgo,
            redactValues: isEgo || Boolean(policy.redactArgs),
            label: `外部工具 '${name}' 参数`,
          });
      if (extDisplay.error) {
        hub._setCtxReject(mCtx);
        return mcpText(`Error: ${extDisplay.error}`, true);
      }
      const { __approvalContext: _dropOldCtx, ...baseToolArgs } = effectiveArgs;
      const clonedArgs = isProjectTask ? effectiveArgs : (cloneJsonValue(baseToolArgs) || {});
      const timeoutSec = Math.max(30, Math.min(Number(policy.timeoutSec || 90), 300));
      const ledger = isEgo ? hub._getEgoTaskLedger() : null;
      const hasMatchingLedger = Boolean(isEgo && taskId && ledger && ledger.taskId === taskId);
      const expiresAt = now + APPROVAL_TTL_MS;
      const serverId = policy.serverId || "hub";
      const engine = policy.engine || "external";
      const isMandatory = Boolean(policy.mandatoryApproval);
      const ptScopeField = engine === "project_test" ? { projectScope: policy.projectScope } : null;
      const ptTaskField = isProjectTask ? { projectTaskSummary, taskCfgFp, taskMount } : null;
      const tgTag = pendingTaskGrant ? { taskGrantTag: pendingTaskGrant.tag } : null;
      const argsMeta = {
        name,
        originalName: origName,
        serverId,
        engine,
        approvalPolicy: policy.approvalPolicy || (isEgo ? "always" : "auto"),
        mandatoryApproval: isMandatory,
        redactArgs: isEgo || isProjectTask || Boolean(policy.redactArgs),
        ephemeralArgs: true,
        taskId: isProjectTask ? "" : taskId,
        timeoutSec,
        requestedAt: now,
        ...(isEgo
          ? hasMatchingLedger
            ? { requestedEpoch: Number(ledger.epoch), requestedHandoffSeq: Number(ledger.handoffSeq) }
            : taskId
              ? { requestedEpoch: 0, requestedHandoffSeq: 0 }
              : {}
          : {}),
        args: extDisplay.displayArgs,
        ...ptScopeField,
        ...ptTaskField,
        ...tgTag,
      };
      const externalSummary = {
        name,
        originalName: origName,
        serverId,
        engine,
        mandatoryApproval: isMandatory,
        redactArgs: Boolean(argsMeta.redactArgs),
        taskId: isProjectTask ? "" : taskId,
        args: extDisplay.displayArgs,
        ...ptScopeField,
        ...(isProjectTask ? { projectTaskSummary } : {}),
        ...tgTag,
      };
      const displayCommand = isProjectTask
        ? `${name} [project_task ${projectTaskSummary.fileCount} file(s)]`
        : engine === "project_test"
          ? `${name} [project_test]`
          : `${name} ${JSON.stringify(extDisplay.displayArgs)}`;
      return await hub._enqueuePendingApproval({
        kind: "external_tool",
        command: displayCommand,
        cwd: "",
        timeoutSec,
        riskLevel: isMandatory ? "high" : "moderate",
        reason: engine === "project_test" ? "" : String(sanitizedRawArgs.reason || ""),
        matchedRules: isMandatory
          ? [`external:${serverId}`, "mandatory_human_approval"]
          : [`external:${serverId}`],
        argsMeta,
        ephemeralPayload: {
          kind: "external_tool",
          name,
          args: clonedArgs,
          serverId,
          engine,
          originalName: origName,
          mandatoryApproval: isMandatory,
          taskId: isProjectTask ? "" : taskId,
          timeoutSec,
          ...ptScopeField,
          ...(isProjectTask ? { taskCfgFp, taskMount } : {}),
        },
        ephemeralExpiresAt: expiresAt,
        pendingTaskGrant,
        mCtx,
        extraMcpFields: {
          external_summary: externalSummary,
          ...(isMandatory ? { mandatory_approval: true } : {}),
        },
        message: isEgo
          ? "This ego-browser tool requires human approval in the Web Console. Once approved there, call the tool again with approval_id."
          : isMandatory
            ? "This tool requires mandatory human approval in the Web Console (cannot be bypassed). Once approved there, call the tool again with approval_id."
            : "This external tool requires human approval in the Web Console. Once approved there, call the tool again with approval_id.",
      });
    }
  }

  if (mCtx) {
    if (mCtx.category === "approvalFetch") mCtx.category = "initial";
    mCtx.risk =
      policy &&
      !policy.mandatoryApproval &&
      !policy.requireApproval &&
      policy.engine !== "ego" &&
      policy.engine !== "project_test" &&
      hub._isReadOnlyTool(name)
        ? "low"
        : "unknown";
  }
  const timeoutMs = policy
    ? (policy.engine === "project_test"
        ? 10_000
        : Math.max(45000, Math.min(Number(policy.timeoutSec || 90) * 1000, 300000)))
    : 45000;
  const t0 = Date.now();
  const escalateMs = opts.escalateMs ?? DEFAULT_ESCALATE_MS;
  const callOutcome = await hub._trackCall(mCtx, () =>
    hub._callClientOrEscalate(name, sanitizedRawArgs, {
      maxTimeoutMs: timeoutMs,
      escalateMs,
      summary: policy ? `[hub:${policy.serverId}] ${name}` : name,
      onComplete: (res) => {
        if (policy) {
          hub._recordExternalToolAudit(name, sanitizedRawArgs, policy, res, Date.now() - t0);
        }
        hub._recordDiffIfPresent(name, sanitizedRawArgs, res);
      },
    })
  );
  if (callOutcome.escalated) {
    return hub._formatJobRunningResult(callOutcome.jobId, name, callOutcome.elapsedMs);
  }
  return hub._toMcpResult(callOutcome.res);
}

function checkHubMutationAllowed(hub) {
  if (hub._deleted) return failRes(410, "Device deleted");
  if (hub._isAutomationStopped()) {
    return failRes(409, "[AUTOMATION STOPPED] External MCP changes are blocked while automation is stopped.");
  }
  if (hub._getKv("mode", DEFAULT_GATEWAY_MODE) === "readonly") {
    return failRes(403, "Device is in readonly mode; external MCP changes are blocked.");
  }
  if (!hub._getClientSocket()) {
    return failRes(409, "Local device is offline. Start node client/index.mjs on your PC.");
  }
  return null;
}

async function invokeHubRpc(hub, method, payload, timeoutMs, fallbackError) {
  let rpcRes;
  try {
    rpcRes = await hub._callClient(method, payload, timeoutMs);
  } catch (err) {
    return { ok: false, errRes: failRes(503, redactSensitiveText(err?.message || "Local client RPC failed")) };
  }
  if (!rpcRes?.ok) {
    return {
      ok: false,
      errRes: failRes(Number(rpcRes?.meta?.status || 400), redactSensitiveText(rpcRes?.text || fallbackError)),
    };
  }
  return { ok: true, rpcRes };
}

function finishHubServerMutation(hub, cleanId, runtime = null) {
  const externalServersState = getExternalServerListState(hub);
  const externalToolsState = getExternalToolListState(hub);
  hub._broadcastMeta();
  return {
    ok: true,
    serverId: cleanId,
    ...(runtime !== undefined && runtime !== null ? { runtime } : {}),
    externalServersState,
    externalToolsState,
  };
}

function isProjectTestServerId(hub, serverId) {
  const list = hub._getKv("configuredServers", []);
  return Array.isArray(list) && list.some((s) => s?.serverId === serverId && s.builtinEngine === "project_test");
}

export async function setExternalServerModeImpl(hub, serverId, mode) {
  const cleanId = typeof serverId === "string" ? serverId.trim().slice(0, 64) : "";
  const cleanMode = typeof mode === "string" ? mode.trim() : "";
  if (!cleanId) return failRes(400, "Invalid serverId");
  if (cleanMode !== "direct" && cleanMode !== "catalog") {
    return failRes(400, "mode must be 'direct' or 'catalog'");
  }
  const prev = hub._getKv("externalServerModes", {});
  const prevSrvMode = prev && typeof prev === "object" && !Array.isArray(prev) ? prev[cleanId] : undefined;
  const next = prev && typeof prev === "object" && !Array.isArray(prev) ? { ...prev } : {};
  next[cleanId] = cleanMode;
  hub._setKv("externalServerModes", next);
  if (prevSrvMode !== cleanMode) {
    dropPendingTaskGrantsByServer(hub, cleanId);
    if (hub._tg.active?.serverId === cleanId) revokeTaskGrant(hub, "Server mode changed");
  }
  const externalServersState = getExternalServerListState(hub);
  hub._broadcastUi(() => ({
    type: "patch",
    externalServersState,
    externalToolsCount: hub._getKv("externalTools", []).length,
  }));
  return { ok: true, externalServersState };
}

export async function upsertExternalServerImpl(hub, serverId, payload = {}) {
  const blocked = checkHubMutationAllowed(hub);
  if (blocked) return blocked;

  const cleanId = typeof serverId === "string" ? serverId.trim() : "";
  if (!SERVER_ID_RE.test(cleanId)) {
    return failRes(400, "Invalid serverId (1-48 chars: a-zA-Z0-9_-)");
  }
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    return failRes(400, "Invalid payload object");
  }
  if (
    isProjectTestServerId(hub, cleanId) ||
    payload.transport === "builtin_test" ||
    payload.builtinEngine === "project_test"
  ) {
    return failRes(403, "project_test is managed locally and cannot be configured remotely.");
  }
  if (Object.hasOwn(payload, "allowUnsafeBrowserCode")) {
    return failRes(403, "allowUnsafeBrowserCode is managed locally.");
  }
  const { exposureMode, ...cfg } = payload;
  if (exposureMode !== undefined && exposureMode !== "direct" && exposureMode !== "catalog") {
    return failRes(400, "exposureMode must be 'direct' or 'catalog'");
  }
  if (cfg.transport !== undefined && !["stdio", "http", "sse"].includes(cfg.transport)) {
    return failRes(400, "transport must be 'stdio', 'http', or 'sse'");
  }
  if ((cfg.transport === "http" || cfg.transport === "sse") && typeof cfg.url === "string") {
    try {
      const u = new URL(cfg.url.trim());
      if (u.protocol !== "http:" && u.protocol !== "https:") {
        return failRes(400, "url protocol must be http: or https:");
      }
    } catch {
      return failRes(400, "Invalid URL");
    }
  }

  const rpc = await invokeHubRpc(hub, "hub_upsert_server", { serverId: cleanId, config: cfg }, 40000, "Failed to update external MCP server");
  if (!rpc.ok) return rpc.errRes;

  if (exposureMode === "direct" || exposureMode === "catalog") {
    const prevModes = hub._getKv("externalServerModes", {});
    const nextModes = prevModes && typeof prevModes === "object" && !Array.isArray(prevModes) ? { ...prevModes } : {};
    nextModes[cleanId] = exposureMode;
    hub._setKv("externalServerModes", nextModes);
  }

  return finishHubServerMutation(hub, cleanId, rpc.rpcRes.meta?.runtime || null);
}

export async function deleteExternalServerImpl(hub, serverId) {
  const blocked = checkHubMutationAllowed(hub);
  if (blocked) return blocked;

  const cleanId = typeof serverId === "string" ? serverId.trim() : "";
  if (!SERVER_ID_RE.test(cleanId)) {
    return failRes(400, "Invalid serverId");
  }
  if (isProjectTestServerId(hub, cleanId)) {
    return failRes(403, "project_test is managed locally and cannot be deleted remotely.");
  }

  const rpc = await invokeHubRpc(hub, "hub_delete_server", { serverId: cleanId }, 25000, "Failed to delete external MCP server");
  if (!rpc.ok) return rpc.errRes;

  const prevSrvModes = hub._getKv("externalServerModes", {});
  if (prevSrvModes && typeof prevSrvModes === "object" && Object.prototype.hasOwnProperty.call(prevSrvModes, cleanId)) {
    const nextSrvModes = { ...prevSrvModes };
    delete nextSrvModes[cleanId];
    hub._setKv("externalServerModes", nextSrvModes);
  }
  clearLiveKeysForServer(hub._tg, hub._getKv("externalPolicies", {}) || {}, cleanId);
  dropPendingTaskGrantsByServer(hub, cleanId);
  if (hub._tg.active?.serverId === cleanId) revokeTaskGrant(hub, "Server deleted");

  const extPolicies = hub._getKv("externalPolicies", {}) || {};
  const prevToolModes = hub._getKv("externalToolModes", {});
  if (prevToolModes && typeof prevToolModes === "object") {
    let pruned = false;
    const nextToolModes = { ...prevToolModes };
    for (const tName of Object.keys(nextToolModes)) {
      if (!Object.prototype.hasOwnProperty.call(extPolicies, tName)) {
        delete nextToolModes[tName];
        pruned = true;
      }
    }
    if (pruned) hub._setKv("externalToolModes", nextToolModes);
  }

  return finishHubServerMutation(hub, cleanId, undefined);
}

export async function reloadExternalServerImpl(hub, serverId = "") {
  const blocked = checkHubMutationAllowed(hub);
  if (blocked) return blocked;

  const cleanId = typeof serverId === "string" ? serverId.trim() : "";
  if (cleanId && !SERVER_ID_RE.test(cleanId)) {
    return failRes(400, "Invalid serverId");
  }
  if (cleanId && isProjectTestServerId(hub, cleanId)) {
    return failRes(403, "project_test is managed locally and cannot be reloaded remotely.");
  }

  const rpc = await invokeHubRpc(hub, "hub_reload_server", { serverId: cleanId }, 40000, "Failed to reload external MCP");
  if (!rpc.ok) return rpc.errRes;

  return finishHubServerMutation(hub, cleanId, rpc.rpcRes.meta?.runtime || null);
}

export async function setExternalToolModeImpl(hub, toolName, mode) {
  const cleanName = typeof toolName === "string" ? toolName.trim() : "";
  const cleanMode = typeof mode === "string" ? mode.trim() : "";
  if (!cleanName || cleanName.length > 128) {
    return failRes(400, "Invalid toolName");
  }
  if (!["disabled", "approval", "allow", "default"].includes(cleanMode)) {
    return failRes(400, "mode must be 'disabled', 'approval', 'allow', or 'default'");
  }
  const extPoliciesCheck = hub._getKv("externalPolicies", {});
  const baseCheck = extPoliciesCheck && typeof extPoliciesCheck === "object" ? extPoliciesCheck[cleanName] : null;
  if (
    baseCheck?.engine === "project_test" &&
    isProjectTaskName(fallbackOriginalName(cleanName, baseCheck.originalName))
  ) {
    return failRes(403, "project_task tool is managed locally and cannot be modified remotely.");
  }
  if (cleanMode === "allow") {
    const extPolicies = hub._getKv("externalPolicies", {});
    const base = extPolicies && typeof extPolicies === "object" ? extPolicies[cleanName] : null;
    const isMandatory = requiresMandatoryApproval({
      engine: base?.engine,
      originalName: fallbackOriginalName(cleanName, base?.originalName),
      approvalPolicy: base?.approvalPolicy,
      mandatoryApproval: base?.mandatoryApproval === true,
    });
    if (isMandatory) {
      return failRes(403, `Tool '${cleanName}' requires mandatory human approval and cannot be set to 'allow'.`);
    }
  }
  const overrides = hub._getKv("externalToolModes", {});
  const prevOv = overrides && typeof overrides === "object" && !Array.isArray(overrides) ? overrides[cleanName] : undefined;
  const nextOv = cleanMode === "default" ? undefined : cleanMode;
  const next = overrides && typeof overrides === "object" && !Array.isArray(overrides) ? { ...overrides } : {};
  if (cleanMode === "default") {
    delete next[cleanName];
  } else {
    next[cleanName] = cleanMode;
  }
  hub._setKv("externalToolModes", next);
  if (prevOv !== nextOv) {
    dropPendingTaskGrantsByTool(hub, cleanName);
    if (hub._tg.active?.toolName === cleanName || cleanMode === "disabled") {
      revokeTaskGrant(hub, "Tool policy changed");
    }
  }
  const externalToolsState = getExternalToolListState(hub);
  const externalServersState = getExternalServerListState(hub);
  hub._broadcastUi(() => ({ type: "patch", externalToolsState, externalServersState }));
  return { ok: true, externalToolsState, externalServersState };
}
