// Task-grant v1 local enforcement helper:
// Allows at most 3 identical repeat low-risk, read-only external HTTP/SSE MCP queries
// within 5 minutes after one explicit admin approval, strictly opt-in via local servers.json
// `taskGrantTools`. Default-off with zero default allowlist.

import crypto from "node:crypto";
import { PROJECT_TASK_MAX_COMPACT_BYTES, isProjectTaskName, parseProjectTaskArgs } from "../shared/project-task.mjs";
import { APPROVAL_ID_RE } from "./local-authority.mjs";

export const TASK_GRANT_KEY_RE = /^[0-9a-f]{32}$/;
export const MAX_TASK_GRANT_TTL_MS = 300_000;
export const MAX_TASK_GRANT_SEQ = 3;
export const MAX_CONSUMED_GRANT_IDS = 500;

export const FORBIDDEN_TASK_GRANT_ARG_KEYS = new Set([
  "taskGrantContext",
  "__taskGrantContext",
  "taskGrantKey",
  "__taskGrantKey",
  "taskGrant",
  "__taskGrant",
]);

const EXPECTED_CONTEXT_KEYS = new Set(["id", "key", "seq", "ttlMs"]);
const PROJECT_TEST_ORIGINAL_NAME_RE = /^run_[0-9a-f]{24}$/;
const PROJECT_TEST_SCOPE_LINE_RE = /^[a-zA-Z0-9_./-]{1,120}$/;

export function isValidProjectScopeString(scope) {
  if (typeof scope !== "string" || !scope || scope.includes("\r")) return false;
  const lines = scope.split("\n");
  if (lines.length < 1 || lines.length > 17) return false;
  for (const line of lines) {
    if (!PROJECT_TEST_SCOPE_LINE_RE.test(line)) return false;
  }
  return true;
}

export function isEligibleForProjectTestTaskGrant(route) {
  if (!route || typeof route !== "object") return false;
  if (route.allowTaskGrant !== true) return false;
  if (route.engine !== "project_test") return false;
  if (route.transport !== "builtin_test") return false;
  if (route.approvalPolicy !== "always") return false;
  if (route.mandatoryApproval !== true) return false;
  if (route.noBatch !== true) return false;
  if (route.redactArgs !== false) return false;
  if (route.readOnlyHint !== false) return false;
  if (typeof route.originalName !== "string") return false;
  if (!isValidProjectScopeString(route.projectScope)) return false;
  if (isProjectTaskName(route.originalName)) {
    if (route.allowTaskEdits !== true) return false;
    if (route.projectScope.split("\n").length < 2) return false;
    return true;
  }
  return PROJECT_TEST_ORIGINAL_NAME_RE.test(route.originalName);
}

function isEligibleForAnyTaskGrant(route) {
  return isEligibleForTaskGrant(route) || isEligibleForProjectTestTaskGrant(route);
}

function isPlainObject(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function timingSafeHexEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  if (!TASK_GRANT_KEY_RE.test(a) || !TASK_GRANT_KEY_RE.test(b)) return false;
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export function generateTaskGrantKey() {
  return crypto.randomBytes(16).toString("hex");
}

export function parseLocalTaskGrantTools(rawList, serverId = "") {
  if (rawList === undefined) return new Set();
  if (!Array.isArray(rawList)) {
    console.error(
      `[task-grant] Invalid local taskGrantTools for server '${serverId}': expected array of original tool names; disabling task grants for this server.`
    );
    return new Set();
  }
  const out = new Set();
  for (const item of rawList) {
    if (typeof item !== "string") {
      console.error(
        `[task-grant] Ignoring non-string taskGrantTools entry for server '${serverId}'.`
      );
      continue;
    }
    const trimmed = item.trim();
    if (!trimmed || trimmed !== item) {
      console.error(
        `[task-grant] Ignoring empty or untrimmed taskGrantTools entry for server '${serverId}'.`
      );
      continue;
    }
    out.add(trimmed);
  }
  return out;
}

export function isEligibleForTaskGrant(route) {
  if (!route || typeof route !== "object") return false;
  if (route.inLocalTaskGrantTools !== true) return false;
  if (route.engine !== "external") return false;
  if (route.transport !== "http" && route.transport !== "sse") return false;
  if (route.approvalPolicy !== "auto") return false;
  if (route.mandatoryApproval === true) return false;
  if (route.noBatch === true) return false;
  if (route.redactArgs === true) return false;
  if (route.readOnlyHint !== true) return false;
  return true;
}

export function validateTaskGrantContext(ctx) {
  if (!isPlainObject(ctx)) {
    return { ok: false, error: "taskGrantContext must be a plain object." };
  }
  const keys = Reflect.ownKeys(ctx);
  if (keys.length !== EXPECTED_CONTEXT_KEYS.size) {
    return { ok: false, error: "taskGrantContext must contain exactly id, key, seq, and ttlMs." };
  }
  for (const k of keys) {
    if (typeof k !== "string" || !EXPECTED_CONTEXT_KEYS.has(k)) {
      return { ok: false, error: "taskGrantContext contains unexpected fields." };
    }
  }
  const { id, key, seq, ttlMs } = ctx;
  if (typeof id !== "string" || !APPROVAL_ID_RE.test(id)) {
    return { ok: false, error: "taskGrantContext.id is invalid." };
  }
  if (typeof key !== "string" || !TASK_GRANT_KEY_RE.test(key)) {
    return { ok: false, error: "taskGrantContext.key is invalid." };
  }
  if (typeof seq !== "number" || !Number.isSafeInteger(seq) || seq < 0 || seq > MAX_TASK_GRANT_SEQ) {
    return { ok: false, error: "taskGrantContext.seq must be a safe integer in 0..3." };
  }
  if (
    typeof ttlMs !== "number" ||
    !Number.isSafeInteger(ttlMs) ||
    ttlMs < 1 ||
    ttlMs > MAX_TASK_GRANT_TTL_MS
  ) {
    return { ok: false, error: `taskGrantContext.ttlMs must be a safe integer in 1..${MAX_TASK_GRANT_TTL_MS}.` };
  }
  return { ok: true, id, key, seq, ttlMs };
}

export function serializeRawArgsForGrant(rawArgs) {
  const candidate = rawArgs === undefined ? {} : rawArgs;
  if (!isPlainObject(candidate)) {
    return { ok: false, error: "Tool arguments must be a plain object for taskGrantContext." };
  }
  try {
    const serialized = JSON.stringify(candidate);
    if (typeof serialized !== "string") {
      return { ok: false, error: "Unable to serialize tool arguments for taskGrantContext." };
    }
    return { ok: true, argsJson: serialized };
  } catch {
    return { ok: false, error: "Tool arguments are not JSON-serializable for taskGrantContext." };
  }
}

export class TaskGrantManager {
  constructor(opts = {}) {
    this.maxConsumedIds =
      Number.isSafeInteger(opts.maxConsumedIds) && opts.maxConsumedIds > 0
        ? opts.maxConsumedIds
        : MAX_CONSUMED_GRANT_IDS;
    this.consumedInitIds = new Map(); // grantId -> expiresAtMonoMs (tombstone)
    this._unrecordedRevokeFloorMonoMs = 0;
    this.activeGrant = null;
    this.activeCalls = new Map(); // callToken -> { grantId, seq, serverId, ac }
  }

  _pruneExpired(nowMonoMs) {
    for (const [id, expiresAt] of this.consumedInitIds.entries()) {
      if (nowMonoMs >= expiresAt) {
        this.consumedInitIds.delete(id);
      }
    }
    if (this._unrecordedRevokeFloorMonoMs && nowMonoMs >= this._unrecordedRevokeFloorMonoMs) {
      this._unrecordedRevokeFloorMonoMs = 0;
    }
    if (this.activeGrant && nowMonoMs >= this.activeGrant.expiresAtMonoMs) {
      const expiredId = this.activeGrant.id;
      this.activeGrant = null;
      this._abortCalls((entry) => entry.grantId === expiredId, "task_grant_expired");
    }
  }

  _abortCalls(predicate, reason = "task_grant_revoked") {
    let abortedCount = 0;
    for (const entry of this.activeCalls.values()) {
      if (!entry || !predicate(entry)) continue;
      abortedCount++;
      try {
        entry.ac.abort(new Error(reason));
      } catch {}
    }
    return abortedCount;
  }

  _tombstoneId(grantId, nowMonoMs) {
    const expiresAt = nowMonoMs + MAX_TASK_GRANT_TTL_MS;
    const prev = this.consumedInitIds.get(grantId);
    if (prev !== undefined) {
      this.consumedInitIds.set(grantId, Math.max(prev, expiresAt));
      return true;
    }
    if (this.consumedInitIds.size >= this.maxConsumedIds) {
      // Fail closed: never FIFO-evict unexpired tombstones; remember an overflow floor.
      this._unrecordedRevokeFloorMonoMs = Math.max(this._unrecordedRevokeFloorMonoMs, expiresAt);
      return false;
    }
    this.consumedInitIds.set(grantId, expiresAt);
    return true;
  }

  isRevoked(grantId, nowMonoMs = performance.now()) {
    this._pruneExpired(nowMonoMs);
    if (!grantId || typeof grantId !== "string") return false;
    if (this.activeGrant && this.activeGrant.id === grantId) return false;
    return this.consumedInitIds.has(grantId) || this._unrecordedRevokeFloorMonoMs > nowMonoMs;
  }

  getActiveGrantId(nowMonoMs = performance.now()) {
    this._pruneExpired(nowMonoMs);
    return this.activeGrant ? this.activeGrant.id : "";
  }

  authorize({
    ctx,
    exposedName,
    route,
    argsJson,
    connSessionId = "",
    policyEpoch = 0,
    receivedAtMonoMs,
    nowMonoMs = performance.now(),
  }) {
    if (!isEligibleForAnyTaskGrant(route) || !route.taskGrantKey || !route.mountId) {
      return { ok: false, error: "Tool is not eligible for task-grant execution." };
    }
    const isProjectTest = route.engine === "project_test";
    const isProjectTask = isProjectTest && isProjectTaskName(route.originalName);
    const parsed = validateTaskGrantContext(ctx);
    if (!parsed.ok) return parsed;
    if (typeof argsJson !== "string") {
      return { ok: false, error: "Serialized tool arguments are required for task-grant verification." };
    }
    if (isProjectTask) {
      if (Buffer.byteLength(argsJson, "utf8") > PROJECT_TASK_MAX_COMPACT_BYTES) {
        return { ok: false, error: "project_test task arguments exceed size limit." };
      }
      let parsedArgs;
      try {
        parsedArgs = JSON.parse(argsJson);
      } catch {
        return { ok: false, error: "project_test task arguments must be valid JSON." };
      }
      if (!parseProjectTaskArgs(parsedArgs, route.projectScope)) {
        return { ok: false, error: "project_test task arguments are invalid for scope." };
      }
    } else if (isProjectTest && argsJson !== "{}") {
      return { ok: false, error: "project_test task grant requires empty arguments {}." };
    }
    if (!timingSafeHexEqual(parsed.key, route.taskGrantKey)) {
      return { ok: false, error: "Task-grant key does not match the mounted tool." };
    }

    const baseReceived = Number.isFinite(receivedAtMonoMs) ? Math.min(receivedAtMonoMs, nowMonoMs) : nowMonoMs;
    const queueDelayMs = Math.max(0, nowMonoMs - baseReceived);
    const workerRemainingMs = parsed.ttlMs - queueDelayMs;
    if (workerRemainingMs <= 0) {
      return { ok: false, error: "Task-grant TTL expired while queued." };
    }

    this._pruneExpired(nowMonoMs);

    if (parsed.seq === 0) {
      if (this.consumedInitIds.has(parsed.id)) {
        return { ok: false, error: "Task-grant ID was already consumed or revoked." };
      }
      if (this._unrecordedRevokeFloorMonoMs > nowMonoMs) {
        return { ok: false, error: "Task-grant replay ledger is temporarily locked after revoke overflow." };
      }
      if (this.consumedInitIds.size >= this.maxConsumedIds) {
        return { ok: false, error: "Task-grant replay ledger is full; refusing new grant until expired entries drain." };
      }

      // Max 1 active grant per device: revoke and abort any previous active grant first.
      if (this.activeGrant) {
        const prevId = this.activeGrant.id;
        this._tombstoneId(prevId, nowMonoMs);
        this.activeGrant = null;
        this._abortCalls((entry) => entry.grantId === prevId, "task_grant_replaced");
      }

      this._tombstoneId(parsed.id, nowMonoMs);
      const expiresAtMonoMs = baseReceived + parsed.ttlMs;
      this.activeGrant = {
        id: parsed.id,
        key: parsed.key,
        exposedName,
        serverId: route.serverId,
        originalName: route.originalName,
        mountId: route.mountId,
        engine: route.engine,
        ...(isProjectTest ? { projectScope: route.projectScope } : {}),
        ...(isProjectTask ? { isProjectTask: true } : {}),
        connSessionId: String(connSessionId),
        policyEpoch: Number(policyEpoch) || 0,
        argsJson,
        initialTtlMs: parsed.ttlMs,
        expiresAtMonoMs,
        initSucceeded: false,
        pendingSeq: 0,
        lastSeq: 0,
        usedSeqs: new Set([0]),
      };
      return {
        ok: true,
        grantId: parsed.id,
        seq: 0,
        remainingMs: Math.max(0, expiresAtMonoMs - nowMonoMs),
      };
    }

    // seq === 1..3
    const grant = this.activeGrant;
    if (!grant || grant.id !== parsed.id) {
      return { ok: false, error: "No matching active task grant for repeat execution." };
    }
    if (!timingSafeHexEqual(parsed.key, grant.key)) {
      return { ok: false, error: "Task-grant key does not match the active grant." };
    }
    if (
      grant.exposedName !== exposedName ||
      grant.serverId !== route.serverId ||
      grant.originalName !== route.originalName ||
      grant.mountId !== route.mountId ||
      grant.engine !== route.engine ||
      Boolean(grant.isProjectTask) !== isProjectTask ||
      (isProjectTest && grant.projectScope !== route.projectScope)
    ) {
      return { ok: false, error: "Task-grant target does not match the active grant." };
    }
    if (grant.connSessionId !== String(connSessionId) || grant.policyEpoch !== (Number(policyEpoch) || 0)) {
      return { ok: false, error: "Task-grant connection or policy epoch does not match the active grant." };
    }
    if (!isProjectTask && grant.argsJson !== argsJson) {
      return { ok: false, error: "Task-grant arguments do not match verbatim." };
    }
    if (!grant.initSucceeded) {
      return { ok: false, error: "Initial task-grant call (seq=0) has not completed successfully." };
    }
    const hasInFlightCall = [...this.activeCalls.values()].some(
      (entry) => entry && entry.grantId === grant.id
    );
    if (grant.pendingSeq !== null || hasInFlightCall) {
      return { ok: false, error: "Another call for this task grant is still in flight." };
    }
    if (parsed.seq <= grant.lastSeq || grant.usedSeqs.has(parsed.seq)) {
      return { ok: false, error: "Task-grant sequence number is invalid or already consumed." };
    }
    if (parsed.seq !== grant.lastSeq + 1) {
      return { ok: false, error: "Task-grant sequence numbers must be consumed sequentially (0->1->2->3)." };
    }
    if (parsed.ttlMs > grant.initialTtlMs) {
      return { ok: false, error: "Task-grant TTL cannot be extended." };
    }
    const localRemainingMs = grant.expiresAtMonoMs - nowMonoMs;
    if (localRemainingMs <= 0) {
      const expiredId = grant.id;
      this.activeGrant = null;
      this._abortCalls((entry) => entry.grantId === expiredId, "task_grant_expired");
      return { ok: false, error: "Task grant has expired." };
    }

    const tightenedExpiry = Math.min(grant.expiresAtMonoMs, baseReceived + parsed.ttlMs);
    const remainingMs = tightenedExpiry - nowMonoMs;
    if (remainingMs <= 0) {
      const expiredId = grant.id;
      this.activeGrant = null;
      this._abortCalls((entry) => entry.grantId === expiredId, "task_grant_expired");
      return { ok: false, error: "Task grant has expired." };
    }

    grant.expiresAtMonoMs = tightenedExpiry;
    grant.lastSeq = parsed.seq;
    grant.usedSeqs.add(parsed.seq);
    grant.pendingSeq = parsed.seq;
    return {
      ok: true,
      grantId: grant.id,
      seq: parsed.seq,
      remainingMs,
    };
  }

  beginInFlightCall(grantId, seq, serverId = "", externalSignal = null) {
    const ac = new AbortController();
    const token = Symbol("task_grant_call");
    const onExternalAbort = () => {
      try {
        ac.abort(externalSignal?.reason || new Error("Operation aborted"));
      } catch {}
    };
    if (externalSignal) {
      if (externalSignal.aborted) {
        onExternalAbort();
      } else {
        externalSignal.addEventListener("abort", onExternalAbort, { once: true });
      }
    }
    const entry = { grantId, seq, serverId, ac };
    this.activeCalls.set(token, entry);
    let released = false;
    const isGrantActive = (nowMonoMs = performance.now()) => {
      this._pruneExpired(nowMonoMs);
      return Boolean(
        this.activeGrant &&
          this.activeGrant.id === grantId &&
          nowMonoMs < this.activeGrant.expiresAtMonoMs
      );
    };
    const markSucceeded = (nowMonoMs = performance.now()) => {
      if (released || ac.signal.aborted || !isGrantActive(nowMonoMs)) {
        return false;
      }
      if (this.activeGrant.pendingSeq !== seq) {
        return false;
      }
      if (seq === 0) {
        this.activeGrant.initSucceeded = true;
      }
      return true;
    };
    return {
      signal: ac.signal,
      isAborted: () => ac.signal.aborted,
      isGrantActive,
      markSucceeded,
      release: () => {
        if (released) return;
        released = true;
        this.activeCalls.delete(token);
        if (this.activeGrant && this.activeGrant.id === grantId && this.activeGrant.pendingSeq === seq) {
          this.activeGrant.pendingSeq = null;
        }
        if (externalSignal) {
          externalSignal.removeEventListener("abort", onExternalAbort);
        }
      },
    };
  }

  revoke(grantId = "", reason = "task_grant_revoked", nowMonoMs = performance.now()) {
    this._pruneExpired(nowMonoMs);
    const cleanId = typeof grantId === "string" ? grantId : "";
    if (cleanId) {
      if (!APPROVAL_ID_RE.test(cleanId)) {
        return { ok: false, clearedActive: false, abortedCount: 0 };
      }
      this._tombstoneId(cleanId, nowMonoMs);
      let clearedActive = false;
      if (this.activeGrant && this.activeGrant.id === cleanId) {
        this.activeGrant = null;
        clearedActive = true;
      }
      const abortedCount = this._abortCalls((entry) => entry.grantId === cleanId, reason);
      return { ok: true, clearedActive, abortedCount };
    }

    let clearedActive = false;
    if (this.activeGrant) {
      this._tombstoneId(this.activeGrant.id, nowMonoMs);
      this.activeGrant = null;
      clearedActive = true;
    }
    const abortedCount = this._abortCalls(() => true, reason);
    return { ok: true, clearedActive, abortedCount };
  }

  revokeForServer(serverId, reason = "server_changed", nowMonoMs = performance.now()) {
    this._pruneExpired(nowMonoMs);
    const cleanSrv = typeof serverId === "string" ? serverId : "";
    if (!cleanSrv) return { ok: false, clearedActive: false, abortedCount: 0 };
    let clearedActive = false;
    let targetGrantId = "";
    if (this.activeGrant && this.activeGrant.serverId === cleanSrv) {
      targetGrantId = this.activeGrant.id;
      this._tombstoneId(targetGrantId, nowMonoMs);
      this.activeGrant = null;
      clearedActive = true;
    }
    const abortedCount = this._abortCalls(
      (entry) => entry.serverId === cleanSrv || (Boolean(targetGrantId) && entry.grantId === targetGrantId),
      reason
    );
    return { ok: true, clearedActive, abortedCount };
  }
}
