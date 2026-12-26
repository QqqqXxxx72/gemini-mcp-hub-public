// In-memory task-scoped temporary grant manager (Worker Durable Object only; never persisted).
// Session IDs, credential digests, and live client taskGrantKeys stay strictly in RAM.

import { DEFAULT_GATEWAY_MODE } from "../shared/operation-policy.mjs";
import { randomToken, sha256Base64Url } from "./crypto.mjs";
import { isProjectTaskName, parseProjectTaskArgs } from "../shared/project-task.mjs";

export { isProjectTaskName, parseProjectTaskArgs };

const enc = new TextEncoder();
const utf8ByteLength = (str) => enc.encode(String(str ?? "")).byteLength;

export const TG_STATE_KV_KEY = "tg_state_v1";
export const TASK_GRANT_TTL_MS = 300_000;
const TASK_SESSION_TTL_MS = 30 * 60 * 1000;
const MAX_TASK_SESSIONS = 64;
const MAX_OBSERVE_SESSIONS = 32;
const MAX_PENDING_GRANTS = 32;
const TASK_GRANT_MAX_REPEATS = 3;
const SCHEMA_RECOVERY_TIMEOUT_MS = 1_500;
const SCHEMA_RECOVERY_COOLDOWN_MS = 10_000;
const TASK_GRANT_KEY_RE = /^[0-9a-f]{32}$/;
const PROJECT_TEST_ORIG_RE = /^run_[0-9a-f]{24}$/;
const PROJECT_SCOPE_LINE_RE = /^[a-zA-Z0-9_./-]+$/;
const FORBIDDEN_CONTEXT_KEYS = ["__approvalContext", "__taskGrantContext", "taskGrantContext"];

export function createTaskGrantState() {
  return {
    sessions: new Map(),
    pending: new Map(),
    liveKeys: new Map(),
    liveKeysConnId: "",
    active: null,
    grantEpoch: 0,
    sessionEpoch: 0,
    expiryTimer: null,
    schemaSyncPromise: null,
    schemaSyncWaiter: null,
    lastSchemaReqAt: 0,
  };
}

function clearGrantExpiryTimer(state) {
  if (state.expiryTimer) {
    clearTimeout(state.expiryTimer);
    state.expiryTimer = null;
  }
}

function scheduleGrantExpiryTimer(hub, activeGrant) {
  const state = hub._tg;
  clearGrantExpiryTimer(state);
  const delayMs = Math.max(0, activeGrant.expiresAt - Date.now());
  const { id: grantId, grantEpoch } = activeGrant;
  const timer = setTimeout(() => {
    if (state.expiryTimer === timer) state.expiryTimer = null;
    if (state.active?.id === grantId && state.active?.grantEpoch === grantEpoch) {
      revokeTaskGrant(hub, "Task grant expired", { expectedId: grantId });
    }
  }, delayMs);
  timer.unref?.();
  state.expiryTimer = timer;
}

function resolveSchemaSync(state) {
  const waiter = state.schemaSyncWaiter;
  state.schemaSyncWaiter = null;
  state.schemaSyncPromise = null;
  if (waiter) waiter();
}

function recoverLiveGrantKeysIfNeeded(hub) {
  const state = hub._tg;
  if (state.liveKeys.size > 0 || hub._getKv("hasTaskGrantTools", false) !== true) {
    return null;
  }
  const conn = getClientConnection(hub);
  if (!conn.socket || !conn.ready || (conn.socket.readyState !== undefined && conn.socket.readyState !== 1)) {
    return null;
  }
  if (state.schemaSyncPromise) {
    return state.schemaSyncPromise;
  }
  const now = Date.now();
  if (state.lastSchemaReqAt > 0 && now - state.lastSchemaReqAt < SCHEMA_RECOVERY_COOLDOWN_MS) {
    return null;
  }
  state.lastSchemaReqAt = now;
  const promise = new Promise((resolve) => {
    let settled = false;
    const finish = () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (state.schemaSyncWaiter === finish) state.schemaSyncWaiter = null;
      if (state.schemaSyncPromise === promise) state.schemaSyncPromise = null;
      resolve();
    };
    const timer = setTimeout(finish, SCHEMA_RECOVERY_TIMEOUT_MS);
    state.schemaSyncWaiter = finish;
    hub._sendToClient(conn.socket, { type: "need_schemas" }).catch(finish);
  });
  state.schemaSyncPromise = promise;
  return promise;
}

export function isValidProjectTestOriginalName(name) {
  return typeof name === "string" && PROJECT_TEST_ORIG_RE.test(name);
}

export function normalizeProjectScope(raw) {
  if (typeof raw !== "string" || !raw || raw.includes("\r")) return "";
  const lines = raw.split("\n");
  if (lines.length < 1 || lines.length > 17) return "";
  for (const line of lines) {
    if (!line || line.length > 120 || !PROJECT_SCOPE_LINE_RE.test(line)) return "";
    if (line.startsWith("/") || line.endsWith("/") || line.includes("//")) return "";
    if (line.split("/").some((seg) => !seg || seg === "." || seg === "..")) return "";
  }
  return raw;
}

export function isProjectTestServer(serverDef) {
  return Boolean(
    serverDef &&
      serverDef.transport === "builtin_test" &&
      serverDef.builtinEngine === "project_test" &&
      serverDef.readOnlyConfig === true
  );
}

export function isProjectTaskServer(serverDef) {
  return isProjectTestServer(serverDef) && serverDef.allowTaskEdits === true;
}

export function isProjectTaskScope(projectScope) {
  const norm = normalizeProjectScope(projectScope);
  return Boolean(norm && norm.includes("\n"));
}

export function buildProjectTaskSummary(parsedArgs) {
  if (!parsedArgs || !Array.isArray(parsedArgs.files)) return null;
  const files = parsedArgs.files.map((f) => ({
    path: f.path,
    expectedSha256Prefix: String(f.expected_sha256 || "").slice(0, 16),
    targetBytes: utf8ByteLength(f.target),
    replacementBytes: utf8ByteLength(f.replacement),
  }));
  return { fileCount: files.length, files };
}

export function getProjectTaskMountBinding(hub, policy, originalName) {
  const serverId = String(policy?.serverId || "");
  const srv = (hub._getKv("configuredServers", []) || []).find((s) => s?.serverId === serverId);
  return {
    serverId,
    originalName: String(originalName || ""),
    projectScope: normalizeProjectScope(policy?.projectScope),
    allowTaskEdits: srv?.allowTaskEdits === true,
    policiesHash: String(hub._getKv("policiesHash", "") || ""),
  };
}

export function isSameProjectTaskMount(hub, expected, policy, originalName) {
  if (!expected || typeof expected !== "object") return false;
  const cur = getProjectTaskMountBinding(hub, policy, originalName);
  return (
    cur.allowTaskEdits === true &&
    cur.serverId === expected.serverId &&
    cur.originalName === expected.originalName &&
    cur.projectScope === expected.projectScope &&
    cur.policiesHash === expected.policiesHash
  );
}

export function parseProjectTestResult(rpcResult) {
  if (!rpcResult || rpcResult.ok !== true || typeof rpcResult.text !== "string") return null;
  let obj;
  try {
    obj = JSON.parse(rpcResult.text);
  } catch {
    return null;
  }
  if (!obj || typeof obj !== "object" || Array.isArray(obj) || Object.keys(obj).length !== 3) return null;
  const { status, passed, failed } = obj;
  if (status !== "passed" && status !== "failed") return null;
  if (!Number.isSafeInteger(passed) || passed < 0 || !Number.isSafeInteger(failed) || failed < 0) return null;
  const total = passed + failed;
  if (total < 1 || total > 10000) return null;
  if ((status === "passed" && failed !== 0) || (status === "failed" && failed === 0)) return null;
  return { status, passed, failed };
}

function isBasePolicyEligibleForGrant(policy) {
  if (!policy) return false;
  if (policy.engine === "external") {
    return !policy.redactArgs && policy.approvalPolicy === "auto" && !policy.mandatoryApproval && !policy.noBatch;
  }
  if (policy.engine === "project_test") {
    const isTask = isProjectTaskName(policy.originalName);
    if (!isTask && policy.redactArgs) return false;
    return (
      policy.approvalPolicy === "always" &&
      policy.mandatoryApproval === true &&
      policy.noBatch === true &&
      (isTask
        ? isProjectTaskScope(policy.projectScope)
        : isValidProjectTestOriginalName(policy.originalName) && Boolean(normalizeProjectScope(policy.projectScope)))
    );
  }
  return false;
}

function canKeepGrantAfterResult(isProjectTest, rpcError, rpcResult) {
  if (rpcError) return false;
  return isProjectTest ? Boolean(parseProjectTestResult(rpcResult)) : rpcResult?.ok === true;
}

function formatGrantAuditNote(prefix, id, tag, seqLabel, isProjectTest, rpcResult) {
  const ptStatus = isProjectTest ? ` status=${parseProjectTestResult(rpcResult)?.status || "infra_error"}` : "";
  return `[taskGrant ${prefix}id=${id} tag=${tag} seq=${seqLabel}/${TASK_GRANT_MAX_REPEATS}${ptStatus}]`;
}

export function isValidTaskGrantKey(key) {
  return typeof key === "string" && TASK_GRANT_KEY_RE.test(key);
}

export function findForbiddenContextParam(args) {
  if (!args || typeof args !== "object" || Array.isArray(args)) {
    return "";
  }
  for (const key of FORBIDDEN_CONTEXT_KEYS) {
    if (Object.hasOwn(args, key)) {
      return key;
    }
  }
  return "";
}

function hashCredential(deviceId, authFingerprint) {
  return sha256Base64Url(`${deviceId}:${authFingerprint}`);
}

function isGatewayEligibleForGrant(hub) {
  return !hub._deleted && !hub._isAutomationStopped() && hub._getKv("mode", DEFAULT_GATEWAY_MODE) === "auto";
}

function getClientConnection(hub) {
  const socket = hub._getClientSocket();
  const attachment = socket?.deserializeAttachment?.();
  return {
    socket,
    connId: String(attachment?.connId || ""),
    ready: Boolean(attachment?.ready),
  };
}

function broadcastTaskGrant(hub, publicGrant) {
  hub._broadcastUi(() => ({ type: "patch", taskGrant: publicGrant }));
}

function scheduleTgPersist(hub, opts = undefined) {
  if (typeof hub?._scheduleTgPersist === "function") {
    hub._scheduleTgPersist(opts);
  }
}

async function flushTgPersist(hub) {
  if (typeof hub?._flushTgPersist === "function") {
    await hub._flushTgPersist();
  }
}

function sendClientRevokeByConnId(hub, grantId, connId) {
  if (!grantId) return;
  const targetConnId = String(connId || "");
  let socket = null;
  if (targetConnId && typeof hub?.ctx?.getWebSockets === "function") {
    for (const ws of hub.ctx.getWebSockets("client")) {
      if (ws.readyState !== undefined && ws.readyState !== 1) continue;
      if (String(ws.deserializeAttachment?.()?.connId || "") === targetConnId) {
        socket = ws;
        break;
      }
    }
  } else {
    socket = hub._getClientSocket();
  }
  if (!socket || (socket.readyState !== undefined && socket.readyState !== 1)) return;
  hub._sendToClient(socket, { type: "task_grant_revoke", id: grantId }).catch(() => {});
}

export function exportTaskGrantPublicState(state) {
  const sessions = [];
  for (const [hash, entry] of state.sessions.entries()) {
    if (!hash || !entry || typeof entry !== "object") continue;
    sessions.push([
      hash,
      {
        credHash: String(entry.credHash || ""),
        tokenEpoch: Number(entry.tokenEpoch || 0),
        tag: String(entry.tag || ""),
        expiresAt: Number(entry.expiresAt || 0),
        seenDiscovery: Boolean(entry.seenDiscovery),
        grantEligible: entry.grantEligible === true,
      },
    ]);
  }
  return {
    v: 1,
    grantEpoch: Number(state.grantEpoch || 0),
    sessionEpoch: Number(state.sessionEpoch || 0),
    sessions,
  };
}

export function exportTaskGrantConnSecretState(state, connId) {
  const targetConnId = String(connId || "");
  if (!targetConnId) return null;
  const liveKeys = [];
  for (const [toolName, key] of state.liveKeys.entries()) {
    if (toolName && isValidTaskGrantKey(key)) liveKeys.push([toolName, key]);
  }
  const pending = [];
  for (const [approvalId, entry] of state.pending.entries()) {
    if (approvalId && entry && entry.connId === targetConnId) {
      pending.push([approvalId, entry]);
    }
  }
  const active =
    state.active &&
    state.active.status === "active" &&
    !state.active.inFlight &&
    state.active.connId === targetConnId &&
    state.active.remaining > 0
      ? {
          id: state.active.id,
          sessionHash: state.active.sessionHash,
          credHash: state.active.credHash,
          tokenEpoch: state.active.tokenEpoch,
          connId: state.active.connId,
          toolName: state.active.toolName,
          serverId: state.active.serverId,
          engine: state.active.engine,
          originalName: state.active.originalName,
          ...(state.active.projectScope ? { projectScope: state.active.projectScope } : {}),
          ...(state.active.projectTaskEdits === true ? { projectTaskEdits: true, taskMount: state.active.taskMount } : {}),
          taskGrantKey: state.active.taskGrantKey,
          argsJson: state.active.argsJson,
          tag: state.active.tag,
          workspaceSig: state.active.workspaceSig,
          expiresAt: state.active.expiresAt,
          inFlightRpcId: "",
          status: "active",
          remaining: state.active.remaining,
          nextSeq: state.active.nextSeq,
          inFlight: false,
          grantEpoch: state.active.grantEpoch,
        }
      : null;
  if (liveKeys.length === 0 && pending.length === 0 && !active) return null;
  return { liveKeys, pending, active };
}

export function hydrateTaskGrantState(hub, savedPublic, unsealedConn, liveConnId, now = Date.now()) {
  const state = hub._tg;
  let changed = false;
  if (!savedPublic || typeof savedPublic !== "object") return { changed: false };
  const expectedTokenEpoch = Number(hub._authMeta?.tokenEpoch || 0);
  if (Number.isSafeInteger(savedPublic.grantEpoch) && savedPublic.grantEpoch >= 0) {
    state.grantEpoch = savedPublic.grantEpoch;
  }
  if (Number.isSafeInteger(savedPublic.sessionEpoch) && savedPublic.sessionEpoch >= 0) {
    state.sessionEpoch = savedPublic.sessionEpoch;
  }
  const canKeepRuntime = !hub._deleted && !hub._isAutomationStopped();
  state.sessions.clear();
  if (canKeepRuntime && Array.isArray(savedPublic.sessions)) {
    for (const item of savedPublic.sessions) {
      if (!Array.isArray(item) || item.length !== 2) {
        changed = true;
        continue;
      }
      const [hash, entry] = item;
      if (
        typeof hash !== "string" ||
        !hash ||
        !entry ||
        typeof entry !== "object" ||
        !entry.credHash ||
        Number(entry.tokenEpoch || 0) !== expectedTokenEpoch ||
        !Number.isFinite(Number(entry.expiresAt)) ||
        now >= Number(entry.expiresAt) ||
        state.sessions.size >= MAX_TASK_SESSIONS
      ) {
        changed = true;
        continue;
      }
      state.sessions.set(hash, {
        credHash: String(entry.credHash),
        tokenEpoch: expectedTokenEpoch,
        tag: String(entry.tag || ""),
        expiresAt: Number(entry.expiresAt),
        seenDiscovery: Boolean(entry.seenDiscovery),
        grantEligible: entry.grantEligible === true,
      });
    }
  } else if (Array.isArray(savedPublic.sessions) && savedPublic.sessions.length > 0) {
    changed = true;
  }

  state.liveKeys.clear();
  state.liveKeysConnId = "";
  state.pending.clear();
  clearGrantExpiryTimer(state);
  state.active = null;

  const hasSavedConn = Boolean(savedPublic.connId || savedPublic.connSealed);
  if (!canKeepRuntime || !liveConnId || savedPublic.connId !== liveConnId || !unsealedConn || typeof unsealedConn !== "object") {
    if (hasSavedConn) changed = true;
    return { changed };
  }

  if (Array.isArray(unsealedConn.liveKeys)) {
    for (const item of unsealedConn.liveKeys) {
      if (!Array.isArray(item) || item.length !== 2) {
        changed = true;
        continue;
      }
      const [toolName, key] = item;
      if (typeof toolName === "string" && toolName && isValidTaskGrantKey(key)) {
        state.liveKeys.set(toolName, key);
      } else {
        changed = true;
      }
    }
    state.liveKeysConnId = state.liveKeys.size > 0 ? liveConnId : "";
  }

  if (Array.isArray(unsealedConn.pending)) {
    for (const item of unsealedConn.pending) {
      if (!Array.isArray(item) || item.length !== 2) {
        changed = true;
        continue;
      }
      const [approvalId, entry] = item;
      if (
        typeof approvalId === "string" &&
        approvalId &&
        entry &&
        typeof entry === "object" &&
        entry.connId === liveConnId &&
        Number.isFinite(Number(entry.expiresAt)) &&
        now < Number(entry.expiresAt) &&
        isSessionAlive(state, entry, now) &&
        state.pending.size < MAX_PENDING_GRANTS
      ) {
        state.pending.set(approvalId, entry);
      } else {
        changed = true;
      }
    }
  }

  const cand = unsealedConn.active;
  if (cand && typeof cand === "object") {
    const validActive =
      cand.status === "active" &&
      !cand.inFlight &&
      Number.isSafeInteger(cand.remaining) &&
      cand.remaining > 0 &&
      Number.isSafeInteger(cand.nextSeq) &&
      cand.nextSeq >= 1 &&
      cand.connId === liveConnId &&
      Number.isFinite(Number(cand.expiresAt)) &&
      now < Number(cand.expiresAt) &&
      isGatewayEligibleForGrant(hub) &&
      isSessionAlive(state, cand, now) &&
      hub._workspaceScopeSignature(hub._getKv("workspaces", [])) === cand.workspaceSig &&
      isPolicyEligibleForGrant(hub, cand.toolName, hub._getEffectiveExternalPolicy(cand.toolName), cand);
    if (validActive) {
      state.active = {
        ...cand,
        inFlight: false,
        inFlightRpcId: "",
      };
      scheduleGrantExpiryTimer(hub, state.active);
    } else {
      changed = true;
      if (typeof cand.id === "string" && cand.id && cand.connId === liveConnId) {
        sendClientRevokeByConnId(hub, cand.id, cand.connId);
      }
    }
  }
  return { changed };
}

export function getEarliestTaskGrantExpiry(state) {
  let earliest = Infinity;
  if (state.active && Number.isFinite(Number(state.active.expiresAt))) {
    earliest = Math.min(earliest, Number(state.active.expiresAt));
  }
  for (const entry of state.pending.values()) {
    const exp = Number(entry?.expiresAt || 0);
    if (Number.isFinite(exp) && exp < earliest) earliest = exp;
  }
  for (const entry of state.sessions.values()) {
    const exp = Number(entry?.expiresAt || 0);
    if (Number.isFinite(exp) && exp < earliest) earliest = exp;
  }
  return earliest;
}

export function reconcileExpiredTaskGrants(hub, now = Date.now()) {
  const state = hub._tg;
  let changed = false;
  let activeChanged = false;
  for (const [hash, entry] of state.sessions.entries()) {
    if (!entry || now >= Number(entry.expiresAt || 0)) {
      state.sessions.delete(hash);
      changed = true;
    }
  }
  for (const [apId, entry] of state.pending.entries()) {
    if (!entry || now >= Number(entry.expiresAt || 0) || !isSessionAlive(state, entry, now)) {
      state.pending.delete(apId);
      changed = true;
    }
  }
  if (state.active && (now >= Number(state.active.expiresAt || 0) || !isSessionAlive(state, state.active, now))) {
    revokeTaskGrant(hub, "Task grant expired", { broadcast: false });
    changed = true;
    activeChanged = true;
  }
  if (changed) {
    scheduleTgPersist(hub);
  }
  return { changed, activeChanged };
}

function cancelInFlightGrantRpc(hub, rpcId, reason) {
  if (!rpcId) return;
  const entry = hub.pendingRpc.get(rpcId);
  if (!entry) return;
  if (entry.escalateTimer) clearTimeout(entry.escalateTimer);
  clearTimeout(entry.timer);
  hub.pendingRpc.delete(rpcId);
  hub._sendCancelToClient(entry.ws, rpcId);
  entry.reject(new Error(reason));
}

function getAliveSessionExpiry(state, ref, now) {
  const entry = state.sessions.get(ref.sessionHash);
  if (!entry || entry.grantEligible !== true || now >= entry.expiresAt) return 0;
  if (entry.credHash !== ref.credHash || entry.tokenEpoch !== Number(ref.tokenEpoch || 0)) return 0;
  return Number(entry.expiresAt);
}

function isSessionAlive(state, ref, now) {
  return getAliveSessionExpiry(state, ref, now) > 0;
}

function pruneExpiredPending(state, now) {
  for (const [approvalId, entry] of state.pending) {
    if (!entry || now >= entry.expiresAt) {
      state.pending.delete(approvalId);
    }
  }
}

function dropPendingByField(state, field, value) {
  let dropped = 0;
  for (const [approvalId, entry] of state.pending) {
    if (entry?.[field] === value) {
      state.pending.delete(approvalId);
      dropped += 1;
    }
  }
  return dropped;
}

function broadcastApprovalsPatch(hub, includeNullGrant = false) {
  hub._broadcastUi(() => ({
    type: "patch",
    ...(includeNullGrant ? { taskGrant: null } : {}),
    approvals: hub._queryApprovals(),
  }));
}

function getLiveTaskGrantKey(hub, toolName) {
  const key = hub._tg.liveKeys.get(toolName);
  return isValidTaskGrantKey(key) ? key : "";
}

function isPolicyEligibleForGrant(hub, toolName, policy, expectedRef = null) {
  if (!policy || policy.disabled || !isBasePolicyEligibleForGrant(policy)) {
    return false;
  }
  const liveKey = getLiveTaskGrantKey(hub, toolName);
  if (!liveKey) return false;
  const isProjectTest = policy.engine === "project_test";
  const resolvedOriginal = hub._fallbackOriginalName(toolName, policy.originalName);
  const isProjectTask = isProjectTest && isProjectTaskName(resolvedOriginal);
  if (expectedRef) {
    if (
      liveKey !== expectedRef.taskGrantKey ||
      policy.serverId !== expectedRef.serverId ||
      resolvedOriginal !== expectedRef.originalName ||
      (isProjectTest && policy.projectScope !== expectedRef.projectScope) ||
      (isProjectTest && !isProjectTask && expectedRef.argsJson !== "{}") ||
      (isProjectTask && (expectedRef.projectTaskEdits !== true || !isSameProjectTaskMount(hub, expectedRef.taskMount, policy, resolvedOriginal)))
    ) {
      return false;
    }
  }
  const externalTools = hub._getKv("externalTools", []);
  const toolDef = Array.isArray(externalTools) ? externalTools.find((item) => item?.name === toolName) : null;
  const configuredServers = hub._getKv("configuredServers", []);
  const serverDef = Array.isArray(configuredServers)
    ? configuredServers.find((item) => item?.serverId === policy.serverId)
    : null;
  if (isProjectTest) {
    if (toolDef?.annotations?.readOnlyHint === true) return false;
    if (isProjectTask) {
      return (
        hub._clientHasCap("project-task-v1") &&
        isProjectTaskScope(policy.projectScope) &&
        isProjectTaskServer(serverDef)
      );
    }
    return isValidProjectTestOriginalName(resolvedOriginal) && isProjectTestServer(serverDef);
  }
  if (toolDef?.annotations?.readOnlyHint !== true) return false;
  return serverDef?.transport === "http" || serverDef?.transport === "sse";
}

function normalizeArgsWithoutApprovalCtx(rawArgs) {
  if (!rawArgs || typeof rawArgs !== "object" || Array.isArray(rawArgs)) return {};
  const { __approvalContext: _dropped, ...cleanArgs } = rawArgs;
  return cleanArgs;
}

function invokeGrantToolCall(hub, { toolName, args, grantId, grantKey, seq, ttlMs, timeoutMs, rpcId, guard, grantEpoch, approvalContext }) {
  const payload = {
    name: toolName,
    args,
    ...(approvalContext ? { approvalContext } : {}),
    taskGrantContext: { id: grantId, key: grantKey, seq, ttlMs },
  };
  return hub._callClient("tool_call", payload, timeoutMs, rpcId, {
    ...guard,
    expectedGrantId: grantId,
    expectedGrantEpoch: grantEpoch,
  });
}

// Populate RAM-only live taskGrantKeys from an incoming hello/schemas_sync payload.
// Never copies taskGrantKey into persisted SQLite kv.externalPolicies.
export function syncLiveTaskGrantKeys(state, rawPolicies, sanitizedPolicies, connId = "") {
  state.liveKeys.clear();
  state.liveKeysConnId = "";
  if (rawPolicies && typeof rawPolicies === "object" && sanitizedPolicies && typeof sanitizedPolicies === "object") {
    for (const [toolName, sanitized] of Object.entries(sanitizedPolicies)) {
      const raw = rawPolicies[toolName];
      if (!raw || typeof raw !== "object" || !isBasePolicyEligibleForGrant(sanitized) || !isValidTaskGrantKey(raw.taskGrantKey)) {
        continue;
      }
      state.liveKeys.set(toolName, raw.taskGrantKey);
    }
  }
  state.liveKeysConnId = state.liveKeys.size > 0 ? String(connId || "") : "";
  resolveSchemaSync(state);
}

export function clearLiveKeysForServer(state, sanitizedPolicies, serverId) {
  for (const toolName of [...state.liveKeys.keys()]) {
    const policy = sanitizedPolicies?.[toolName];
    if (!policy || policy.serverId === serverId) {
      state.liveKeys.delete(toolName);
    }
  }
}

export function storePendingTaskGrant(state, approvalId, metadata) {
  const now = Date.now();
  pruneExpiredPending(state, now);
  const sessionExpiresAt = getAliveSessionExpiry(state, metadata, now);
  if (sessionExpiresAt <= now) return;
  while (state.pending.size >= MAX_PENDING_GRANTS) {
    const oldestId = state.pending.keys().next().value;
    if (oldestId === undefined) break;
    state.pending.delete(oldestId);
  }
  state.pending.set(approvalId, {
    ...metadata,
    expiresAt: Math.min(Number(metadata.expiresAt) || sessionExpiresAt, sessionExpiresAt),
  });
}

export function peekPendingTaskGrant(state, approvalId, now = Date.now()) {
  const entry = state.pending.get(approvalId);
  if (!entry || now >= entry.expiresAt) {
    if (entry) state.pending.delete(approvalId);
    return null;
  }
  return entry;
}

export function consumePendingTaskGrant(state, approvalId) {
  const entry = peekPendingTaskGrant(state, approvalId);
  state.pending.delete(approvalId);
  return entry;
}

export function dropPendingTaskGrantsByTool(hub, toolName) {
  if (dropPendingByField(hub._tg, "toolName", toolName) > 0) {
    scheduleTgPersist(hub);
    broadcastApprovalsPatch(hub);
  }
}

export function dropPendingTaskGrantsByServer(hub, serverId) {
  if (dropPendingByField(hub._tg, "serverId", serverId) > 0) {
    scheduleTgPersist(hub);
    broadcastApprovalsPatch(hub);
  }
}

export function projectApprovalsForUi(hub, approvals) {
  if (!Array.isArray(approvals) || approvals.length === 0) return approvals;
  const now = Date.now();
  const canOffer = isGatewayEligibleForGrant(hub);
  return approvals.map((item) => {
    let projected = item;
    if (item?.status === "pending" && item.external_summary?.taskGrantTag) {
      const pending = canOffer ? peekPendingTaskGrant(hub._tg, item.id, now) : null;
      const isTask = item.external_summary.engine === "project_test" && isProjectTaskName(item.external_summary.originalName);
      const scopeOk =
        item.external_summary.engine !== "project_test" ||
        (pending?.projectScope &&
          pending.projectScope === item.external_summary.projectScope &&
          hub._getEffectiveExternalPolicy(pending.toolName)?.projectScope === pending.projectScope &&
          (!isTask || (pending.projectTaskEdits === true && isSameProjectTaskMount(hub, pending.taskMount, hub._getEffectiveExternalPolicy(pending.toolName), item.external_summary.originalName))));
      if (!(pending && scopeOk && isSessionAlive(hub._tg, pending, now))) {
        const { taskGrantTag: _dropped, ...cleanSummary } = item.external_summary;
        projected = { ...item, external_summary: cleanSummary };
      }
    }
    return typeof hub._projectUiApproval === "function" ? hub._projectUiApproval(projected) : projected;
  });
}

export function revokeTaskGrant(
  hub,
  reason,
  { expectedId = null, cancelRpc = true, broadcast = true, clearPending = false, clearSessions = false, clearLiveKeys = false } = {}
) {
  const state = hub._tg;
  const droppedPending = clearPending && state.pending.size > 0;
  if (clearPending) state.pending.clear();
  if (clearSessions) {
    state.sessionEpoch += 1;
    state.sessions.clear();
  }
  if (clearLiveKeys) {
    state.liveKeys.clear();
    state.liveKeysConnId = "";
    state.lastSchemaReqAt = 0;
    resolveSchemaSync(state);
  }
  const active = state.active;
  if (!active || (expectedId !== null && active.id !== expectedId)) {
    if (!active) clearGrantExpiryTimer(state);
    if (clearPending || clearSessions || clearLiveKeys) {
      scheduleTgPersist(hub, { syncClearConn: Boolean(clearLiveKeys || (!state.active && state.pending.size === 0 && state.liveKeys.size === 0)) });
    }
    if (droppedPending && broadcast) {
      broadcastApprovalsPatch(hub);
    }
    return null;
  }
  clearGrantExpiryTimer(state);
  state.grantEpoch += 1;
  state.active = null;
  scheduleTgPersist(hub, { syncClearConn: Boolean(clearLiveKeys) });
  if (cancelRpc) {
    cancelInFlightGrantRpc(hub, active.inFlightRpcId, reason);
  }
  sendClientRevokeByConnId(hub, active.id, active.connId);
  if (broadcast) {
    if (droppedPending) {
      broadcastApprovalsPatch(hub, true);
    } else {
      broadcastTaskGrant(hub, null);
    }
  }
  return active;
}

function findOldestSessionHash(sessions, wantObserve) {
  for (const [hash, entry] of sessions) {
    if ((entry?.grantEligible !== true) === wantObserve) {
      return hash;
    }
  }
  return "";
}

export async function clearObserveOnlySessions(hub) {
  const state = hub._tg;
  let removed = 0;
  for (const [hash, entry] of state.sessions.entries()) {
    if (entry?.grantEligible !== true) {
      state.sessions.delete(hash);
      removed += 1;
    }
  }
  if (removed > 0) {
    scheduleTgPersist(hub);
    await flushTgPersist(hub);
  }
  return removed;
}

export async function issueTaskSession(hub, deviceId, authFingerprint, opts = undefined) {
  if (hub._deleted || hub._isAutomationStopped()) return "";
  hub._ensureKvLoaded();
  const grantEligible = opts?.grantEligible !== false;
  if (!grantEligible && hub._getKv("stdSessionProbe", false) !== true) return "";
  const ownDeviceId = hub._getDeviceId();
  if (!deviceId || !authFingerprint || (ownDeviceId && ownDeviceId !== deviceId)) return "";

  const state = hub._tg;
  const expectedSessionEpoch = state.sessionEpoch;
  const expectedTokenEpoch = Number(hub._authMeta?.tokenEpoch || 0);
  if (grantEligible) {
    const recovery = recoverLiveGrantKeysIfNeeded(hub);
    if (recovery) {
      await recovery;
    }
  }
  const sessionId = `ts_${randomToken(24)}`;
  const sessionHash = await sha256Base64Url(sessionId);
  const credHash = await hashCredential(deviceId, authFingerprint);
  const tag = (await sha256Base64Url(`tag:${sessionHash}`)).slice(0, 12);

  // Re-validate auth/stop state and enforce capacity atomically after the final await.
  const currentDeviceId = hub._getDeviceId();
  if (
    hub._deleted ||
    hub._isAutomationStopped() ||
    (!grantEligible && hub._getKv("stdSessionProbe", false) !== true) ||
    state.sessionEpoch !== expectedSessionEpoch ||
    Number(hub._authMeta?.tokenEpoch || 0) !== expectedTokenEpoch ||
    (currentDeviceId && currentDeviceId !== deviceId)
  ) {
    return "";
  }
  const now = Date.now();
  let droppedPending = 0;
  for (const [existingHash, entry] of state.sessions) {
    if (!entry || now >= entry.expiresAt) {
      state.sessions.delete(existingHash);
      droppedPending += dropPendingByField(state, "sessionHash", existingHash);
    }
  }
  if (!grantEligible) {
    let observeCount = 0;
    for (const entry of state.sessions.values()) {
      if (entry?.grantEligible !== true) observeCount += 1;
    }
    while (observeCount >= MAX_OBSERVE_SESSIONS || state.sessions.size >= MAX_TASK_SESSIONS) {
      const victim = findOldestSessionHash(state.sessions, true);
      if (!victim) return "";
      state.sessions.delete(victim);
      observeCount -= 1;
    }
  } else {
    while (state.sessions.size >= MAX_TASK_SESSIONS) {
      const observeVictim = findOldestSessionHash(state.sessions, true);
      if (observeVictim) {
        state.sessions.delete(observeVictim);
        continue;
      }
      const oldestHash = state.sessions.keys().next().value;
      if (oldestHash === undefined) break;
      state.sessions.delete(oldestHash);
      droppedPending += dropPendingByField(state, "sessionHash", oldestHash);
      if (state.active?.sessionHash === oldestHash) {
        revokeTaskGrant(hub, "Task session evicted");
      }
    }
  }
  if (droppedPending > 0) {
    broadcastApprovalsPatch(hub);
  }
  state.sessions.set(sessionHash, {
    credHash,
    tokenEpoch: expectedTokenEpoch,
    tag,
    expiresAt: now + TASK_SESSION_TTL_MS,
    seenDiscovery: false,
    grantEligible,
  });
  scheduleTgPersist(hub);
  await flushTgPersist(hub);
  void hub._scheduleNextApprovalAlarm?.();
  return sessionId;
}

function isSessionEntryValid(entry, credHash, expectedTokenEpoch, now) {
  return Boolean(
    entry &&
      now < entry.expiresAt &&
      entry.credHash === credHash &&
      entry.tokenEpoch === expectedTokenEpoch
  );
}

export async function observeSessionDiscovery(hub, opts) {
  const sessionId = typeof opts?.taskSessionId === "string" ? opts.taskSessionId.trim() : "";
  if (!sessionId) return null;
  const deviceId = hub._getDeviceId();
  const authFp = typeof opts?.authFp === "string" ? opts.authFp : "";
  if (sessionId.length > 128 || !deviceId || !authFp) {
    return { hasHeader: true, validated: false, firstUse: false };
  }
  const sessionHash = await sha256Base64Url(sessionId);
  const credHash = await hashCredential(deviceId, authFp);
  const entry = hub._tg.sessions.get(sessionHash);
  const expectedTokenEpoch = Number(hub._authMeta?.tokenEpoch || 0);
  if (!isSessionEntryValid(entry, credHash, expectedTokenEpoch, Date.now())) {
    return { hasHeader: true, validated: false, firstUse: false };
  }
  let firstUse = false;
  if (!entry.seenDiscovery) {
    entry.seenDiscovery = true;
    firstUse = true;
    scheduleTgPersist(hub);
    await flushTgPersist(hub);
  }
  return { hasHeader: true, validated: true, firstUse };
}

async function resolveTaskSession(hub, sessionId, authFingerprint, opts = undefined) {
  const requireGrantEligible = opts?.requireGrantEligible !== false;
  const deviceId = hub._getDeviceId();
  if (typeof sessionId !== "string" || !sessionId || sessionId.length > 128 || !deviceId || !authFingerprint) {
    return null;
  }
  const state = hub._tg;
  const sessionHash = await sha256Base64Url(sessionId);
  const credHash = await hashCredential(deviceId, authFingerprint);
  const now = Date.now();
  const entry = state.sessions.get(sessionHash);
  if (!entry || now >= entry.expiresAt) {
    if (entry) {
      state.sessions.delete(sessionHash);
      dropPendingByField(state, "sessionHash", sessionHash);
      if (state.active?.sessionHash === sessionHash) {
        revokeTaskGrant(hub, "Task session expired");
      } else {
        scheduleTgPersist(hub);
      }
    }
    return null;
  }
  const expectedTokenEpoch = Number(hub._authMeta?.tokenEpoch || 0);
  if (!isSessionEntryValid(entry, credHash, expectedTokenEpoch, now)) {
    return null;
  }
  if (requireGrantEligible && entry.grantEligible !== true) {
    return null;
  }
  return { sessionHash, credHash, tokenEpoch: entry.tokenEpoch, tag: entry.tag };
}

export async function endTaskSession(hub, sessionId, authFingerprint) {
  hub._ensureKvLoaded();
  const resolved = await resolveTaskSession(hub, sessionId, authFingerprint, { requireGrantEligible: false });
  if (!resolved) {
    return { ok: false };
  }
  const state = hub._tg;
  state.sessions.delete(resolved.sessionHash);
  const droppedPending = dropPendingByField(state, "sessionHash", resolved.sessionHash);
  if (state.active?.sessionHash === resolved.sessionHash) {
    revokeTaskGrant(hub, "Task session ended");
  } else {
    scheduleTgPersist(hub);
  }
  await flushTgPersist(hub);
  if (droppedPending > 0) {
    broadcastApprovalsPatch(hub);
  }
  return { ok: true };
}

export function getPublicTaskGrant(hub) {
  const active = hub._tg.active;
  if (!active) return null;
  const now = Date.now();
  const liveConnId = getClientConnection(hub).connId;
  if (
    !isGatewayEligibleForGrant(hub) ||
    !liveConnId ||
    active.connId !== liveConnId ||
    now >= active.expiresAt ||
    !isSessionAlive(hub._tg, active, now)
  ) {
    revokeTaskGrant(hub, "Task grant invalidated", { broadcast: false });
    return null;
  }
  if (active.status !== "active" || (active.remaining <= 0 && !active.inFlight)) {
    return null;
  }
  return {
    id: active.id,
    tag: active.tag,
    tool: active.toolName,
    remaining: active.remaining,
    expiresAt: active.expiresAt,
    ...(active.engine === "project_test" ? { kind: "project_test", projectScope: active.projectScope } : {}),
    ...(active.projectTaskEdits === true ? { projectTaskEdits: true } : {}),
  };
}

export function checkActiveTaskGrantBeforeSend(hub, grantId, grantEpoch, toolName, policyOverride = null) {
  if (!isGatewayEligibleForGrant(hub)) {
    return "Task grant unavailable in current gateway state";
  }
  const active = hub._tg.active;
  const now = Date.now();
  if (!active || active.id !== grantId || active.grantEpoch !== grantEpoch || now >= active.expiresAt) {
    return "Task grant expired or revoked before dispatch";
  }
  const policy = policyOverride || hub._getEffectiveExternalPolicy(toolName);
  if (!isPolicyEligibleForGrant(hub, toolName, policy, active)) {
    return "Task grant tool policy changed before dispatch";
  }
  if (!isSessionAlive(hub._tg, active, now)) {
    return "Task session ended or expired before dispatch";
  }
  return "";
}

export function verifyApprovalForTaskGrant(hub, approvalRow, approvalId, liveMode, expectedConnId, execPayload, livePolicy, now) {
  if (approvalRow.kind !== "external_tool" || liveMode !== "auto") {
    return false;
  }
  const pending = peekPendingTaskGrant(hub._tg, approvalId, now);
  if (!pending || pending.connId !== expectedConnId) {
    return false;
  }
  if (getClientConnection(hub).connId !== pending.connId || !isSessionAlive(hub._tg, pending, now)) {
    return false;
  }
  if (!livePolicy) {
    return true;
  }
  const cleanArgs = normalizeArgsWithoutApprovalCtx(execPayload.args);
  return isPolicyEligibleForGrant(hub, execPayload.name, livePolicy, pending) && JSON.stringify(cleanArgs) === pending.argsJson;
}

export async function prepareOrExecuteTaskGrantRepeat(hub, toolName, args, policy, mode, opts) {
  if (mode !== "auto" || !opts?.taskSessionId || !opts?.authFp || !isPolicyEligibleForGrant(hub, toolName, policy)) {
    return null;
  }
  const session = await resolveTaskSession(hub, opts.taskSessionId, opts.authFp);
  if (!session) {
    return null;
  }
  const state = hub._tg;
  const active = state.active;
  const now = Date.now();
  const { connId, ready } = getClientConnection(hub);
  const workspaceSig = hub._workspaceScopeSignature(hub._getKv("workspaces", []));
  const isProjectTest = policy.engine === "project_test";
  const resolvedOrig = hub._fallbackOriginalName(toolName, policy.originalName);
  const isProjectTask = isProjectTest && isProjectTaskName(resolvedOrig);
  let effectiveArgs = args;
  if (isProjectTask) {
    effectiveArgs = parseProjectTaskArgs(args, policy.projectScope);
    if (!effectiveArgs) return null;
  } else if (isProjectTest && JSON.stringify(args) !== "{}") {
    return null;
  }
  const argsJson = JSON.stringify(effectiveArgs);

  if (
    active &&
    active.status === "initializing" &&
    active.sessionHash === session.sessionHash &&
    active.credHash === session.credHash &&
    active.tokenEpoch === session.tokenEpoch &&
    toolName === active.toolName
  ) {
    return {
      result: {
        content: [{ type: "text", text: "Error: Task grant initialization in progress; concurrent reuse is forbidden." }],
        isError: true,
      },
      outcome: "rejected",
    };
  }

  if (active && active.status === "active") {
    if (now >= active.expiresAt || !isSessionAlive(state, active, now)) {
      revokeTaskGrant(hub, "Task grant expired");
    } else if (
      active.sessionHash === session.sessionHash &&
      active.credHash === session.credHash &&
      active.tokenEpoch === session.tokenEpoch &&
      connId === active.connId &&
      toolName === active.toolName &&
      workspaceSig === active.workspaceSig &&
      (isProjectTask
        ? active.projectTaskEdits === true && isSameProjectTaskMount(hub, active.taskMount, policy, resolvedOrig)
        : argsJson === active.argsJson) &&
      !checkActiveTaskGrantBeforeSend(hub, active.id, active.grantEpoch, toolName, policy)
    ) {
      if (active.inFlight) {
        return {
          result: {
            content: [{ type: "text", text: "Error: Task grant already has an in-flight call; concurrent reuse is forbidden." }],
            isError: true,
          },
          outcome: "rejected",
        };
      }
      const ttlMs = Math.floor(Math.min(TASK_GRANT_TTL_MS, active.expiresAt - now));
      if (active.remaining > 0 && active.nextSeq <= TASK_GRANT_MAX_REPEATS && ttlMs > 0) {
        const seq = active.nextSeq;
        active.nextSeq += 1;
        active.remaining -= 1;
        active.inFlight = true;
        const rpcId = `rpc_${randomToken(8)}`;
        active.inFlightRpcId = rpcId;
        scheduleTgPersist(hub);
        broadcastTaskGrant(hub, getPublicTaskGrant(hub));
        const startedAt = Date.now();
        const perRpcMaxMs = isProjectTest ? 10_000 : Math.max(45_000, (Number(policy.timeoutSec) || 90) * 1000);
        const timeoutMs = Math.min(ttlMs, perRpcMaxMs);
        let rpcResult = null;
        let rpcError = null;
        try {
          rpcResult = await invokeGrantToolCall(hub, {
            toolName,
            args: effectiveArgs,
            grantId: active.id,
            grantKey: active.taskGrantKey,
            seq,
            ttlMs,
            timeoutMs,
            rpcId,
            guard: {
              expectedWorkspaceSig: active.workspaceSig,
              expectedConnId: active.connId,
              requireSameConnId: true,
              expectedStopEpoch: hub._getAutomationStop().epoch,
            },
            grantEpoch: active.grantEpoch,
          });
        } catch (err) {
          rpcError = err;
          revokeTaskGrant(hub, err?.message || "Task grant repeat failed", { expectedId: active.id });
        } finally {
          if (state.active === active) {
            active.inFlight = false;
            active.inFlightRpcId = "";
            if (!canKeepGrantAfterResult(isProjectTest, rpcError, rpcResult) || active.remaining <= 0 || Date.now() >= active.expiresAt) {
              revokeTaskGrant(hub, rpcResult?.ok === false ? "Task grant repeat returned error" : "Task grant completed", {
                expectedId: active.id,
              });
            } else {
              scheduleTgPersist(hub);
            }
          }
          await flushTgPersist(hub);
          const auditResult = rpcResult || { ok: false, text: `Error: ${rpcError?.message || "Task grant call aborted"}` };
          const grantNote = formatGrantAuditNote("", active.id, active.tag, seq, isProjectTest, auditResult);
          const auditArgs = isProjectTask ? { projectTaskSummary: buildProjectTaskSummary(effectiveArgs) } : args;
          hub._recordExternalToolAudit(toolName, auditArgs, policy, auditResult, Date.now() - startedAt, grantNote);
        }
        if (rpcError) {
          return {
            result: { content: [{ type: "text", text: `Error: ${rpcError.message}` }], isError: true },
            outcome: "executedError",
          };
        }
        return {
          result: hub._toMcpResult(rpcResult),
          outcome: canKeepGrantAfterResult(isProjectTest, null, rpcResult) ? "executedOk" : "executedError",
        };
      }
      revokeTaskGrant(hub, "Task grant exhausted", { expectedId: active.id });
    }
  }

  if (!ready || !connId) {
    return null;
  }
  return {
    pendingGrant: {
      sessionHash: session.sessionHash,
      credHash: session.credHash,
      tokenEpoch: session.tokenEpoch,
      connId,
      toolName,
      serverId: policy.serverId,
      engine: policy.engine || "external",
      originalName: resolvedOrig,
      ...(isProjectTest ? { projectScope: policy.projectScope } : {}),
      ...(isProjectTask ? { projectTaskEdits: true, taskMount: getProjectTaskMountBinding(hub, policy, resolvedOrig) } : {}),
      taskGrantKey: getLiveTaskGrantKey(hub, toolName),
      argsJson,
      tag: session.tag,
    },
  };
}

export async function executeTaskGrantInitialCall(
  hub,
  approvalId,
  pendingGrant,
  args,
  rpcId,
  rpcTimeoutMs,
  startedAt,
  dispatchGuard,
  approvalContext
) {
  revokeTaskGrant(hub, "Replaced by new task grant");
  const state = hub._tg;
  const { socket, connId } = getClientConnection(hub);
  const now = Math.max(startedAt, Date.now());
  const sessionExpiresAt = getAliveSessionExpiry(state, pendingGrant, now);
  const effectiveExpiresAt = Math.min(startedAt + TASK_GRANT_TTL_MS, sessionExpiresAt);
  const initialTtlMs = Math.floor(Math.min(TASK_GRANT_TTL_MS, effectiveExpiresAt - now));
  const boundedRpcTimeoutMs = Math.min(rpcTimeoutMs, initialTtlMs);
  if (!sessionExpiresAt || !Number.isSafeInteger(initialTtlMs) || initialTtlMs <= 0 || boundedRpcTimeoutMs <= 0) {
    sendClientRevokeByConnId(hub, approvalId, connId || pendingGrant.connId);
    throw new Error("Task session expired before grant dispatch");
  }
  const isProjectTest = pendingGrant.engine === "project_test";
  const effectiveApprovalContext = approvalContext
    ? {
        ...approvalContext,
        workerNow: now,
        expiresAt: now + (isProjectTest ? initialTtlMs : Math.min(Number(approvalContext.issuedTtlMs) || boundedRpcTimeoutMs, initialTtlMs)),
        issuedTtlMs: isProjectTest ? initialTtlMs : Math.min(Number(approvalContext.issuedTtlMs) || boundedRpcTimeoutMs, initialTtlMs),
      }
    : undefined;
  state.grantEpoch += 1;
  const grantEpoch = state.grantEpoch;
  const activeGrant = {
    id: approvalId,
    ...pendingGrant,
    workspaceSig: dispatchGuard.expectedWorkspaceSig,
    expiresAt: effectiveExpiresAt,
    inFlightRpcId: rpcId,
    status: "initializing",
    remaining: 0,
    nextSeq: 1,
    inFlight: true,
    grantEpoch,
  };
  state.active = activeGrant;

  const abortInitialGrant = (reason) => {
    const revoked = revokeTaskGrant(hub, reason, { expectedId: approvalId, cancelRpc: false });
    if (!revoked) {
      sendClientRevokeByConnId(hub, approvalId, connId || pendingGrant.connId);
    }
  };

  let rpcResult;
  try {
    rpcResult = await invokeGrantToolCall(hub, {
      toolName: pendingGrant.toolName,
      args,
      grantId: approvalId,
      grantKey: pendingGrant.taskGrantKey,
      seq: 0,
      ttlMs: initialTtlMs,
      timeoutMs: boundedRpcTimeoutMs,
      rpcId,
      guard: dispatchGuard,
      grantEpoch,
      approvalContext: effectiveApprovalContext,
    });
  } catch (err) {
    abortInitialGrant("Task grant init failed");
    await flushTgPersist(hub);
    throw err;
  }

  const canActivate =
    canKeepGrantAfterResult(isProjectTest, null, rpcResult) &&
    state.active === activeGrant &&
    getClientConnection(hub).socket === socket &&
    !checkActiveTaskGrantBeforeSend(hub, approvalId, grantEpoch, pendingGrant.toolName);
  if (canActivate) {
    activeGrant.status = "active";
    activeGrant.remaining = TASK_GRANT_MAX_REPEATS;
    activeGrant.inFlight = false;
    activeGrant.inFlightRpcId = "";
    scheduleTgPersist(hub);
    await flushTgPersist(hub);
    if (state.active === activeGrant && activeGrant.status === "active") {
      scheduleGrantExpiryTimer(hub, activeGrant);
      void hub._scheduleNextApprovalAlarm?.();
      broadcastTaskGrant(hub, getPublicTaskGrant(hub));
    }
  } else {
    abortInitialGrant("Task grant init aborted");
    await flushTgPersist(hub);
  }
  return rpcResult;
}
