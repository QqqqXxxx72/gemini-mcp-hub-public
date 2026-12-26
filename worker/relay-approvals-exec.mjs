// Approval queue, immutable payload binding verification, settlement, waiting,
// and table-driven decideApproval execution for RelayHub.

import { DEFAULT_GATEWAY_MODE, requiresMandatoryApproval } from "../shared/operation-policy.mjs";
import { redactSensitiveText } from "../shared/sensitive.mjs";
import { getEditVerifyRpcTimeoutMs } from "../shared/timeouts.mjs";
import { randomToken } from "./crypto.mjs";
import { failRes, mcpText } from "./http-util.mjs";
import {
  APPROVAL_TTL_MS,
  buildApprovalBindingSnapshot,
  formatApprovalForUi,
  utf8ByteLength,
} from "./relay-approval.mjs";
import { capApprovalResultJson } from "./relay-audit.mjs";
import { cancelActiveBatchSteps } from "./relay-batch.mjs";
import {
  BUILTIN_TOOL_NAMES,
  fallbackOriginalName,
  getEffectiveExternalPolicy,
  validateExternalExecutionPolicy,
} from "./relay-external.mjs";
import { recordApprovalDecision } from "./relay-metrics.mjs";
import {
  consumePendingTaskGrant,
  executeTaskGrantInitialCall,
  isProjectTaskName,
  parseProjectTestResult,
  storePendingTaskGrant,
  verifyApprovalForTaskGrant,
} from "./relay-task-grant.mjs";

const rejectAp = (hub, ap, id, msg, err = msg) => {
  rejectPendingApprovalRow(hub, ap, id, msg);
  return failRes(409, err);
};

const roRej = (hub, ap, id, tool, args) => {
  const r = hub._isWriteBlockedInReadonly(tool, args);
  return r.blocked ? rejectAp(hub, ap, id, `Error: [READ-ONLY LOCKED] ${r.reason}`, r.reason) : null;
};

export function checkExistingApproval(hub, approvalId, rejectedLabel = "Operation", expectedKind = null, matchSpec = null, mCtx = null) {
  if (mCtx) mCtx.category = "approvalFetch";
  const setFetch = (outcome, res) => {
    if (mCtx) mCtx.outcome = outcome;
    return res;
  };
  hub._reconcileStaleApprovals();
  const rows = hub.sql.exec("SELECT * FROM approvals WHERE id = ?", String(approvalId)).toArray();
  if (!rows.length) {
    return setFetch("invalid", mcpText(`Error: Unknown approval_id '${approvalId}'.`, true));
  }
  const ap = rows[0];
  if (expectedKind && ap.kind !== expectedKind) {
    return setFetch("invalid", mcpText(`Error: Approval (${ap.id}) kind mismatch (expected '${expectedKind}', got '${ap.kind}').`, true));
  }
  if (expectedKind === "external_tool" && matchSpec && typeof matchSpec === "object") {
    try {
      const stored = JSON.parse(ap.args_json || "{}");
      if (matchSpec.toolName && stored.name !== matchSpec.toolName) {
        return setFetch("invalid", mcpText(`Error: Approval (${ap.id}) tool mismatch (expected '${matchSpec.toolName}', got '${stored.name || ""}').`, true));
      }
      if (matchSpec.taskId && stored.taskId && stored.taskId !== matchSpec.taskId) {
        return setFetch("invalid", mcpText(`Error: Approval (${ap.id}) task_id mismatch; cannot reuse approval across tasks.`, true));
      }
    } catch {}
  }
  if (ap.status === "pending") {
    return setFetch(
      "stillPending",
      mcpText(
        JSON.stringify(
          {
            status: "APPROVAL_REQUIRED",
            outcome: "awaiting_fetch",
            do_not_resubmit: true,
            approval_id: ap.id,
            message: "Still awaiting approval in Web Console. Poll with this approval_id instead of resubmitting.",
          },
          null,
          2
        )
      )
    );
  }
  if (ap.status === "executing") {
    return setFetch(
      "inProgress",
      mcpText(
        JSON.stringify(
          {
            status: "APPROVAL_IN_PROGRESS",
            outcome: "awaiting_fetch",
            do_not_resubmit: true,
            approval_id: ap.id,
            message: "Approved operation is currently executing. Fetch again with this approval_id instead of resubmitting.",
          },
          null,
          2
        )
      )
    );
  }
  if (ap.status === "rejected") {
    return setFetch("rejected", mcpText(`Error: ${rejectedLabel} (${ap.id}) was rejected in Web Console.`, true));
  }
  if (ap.status === "expired") {
    return setFetch("expired", mcpText(`Error: ${rejectedLabel} (${ap.id}) expired before approval.`, true));
  }
  if (ap.result_json) {
    let parsed;
    try {
      parsed = JSON.parse(ap.result_json);
    } catch {
      return setFetch("invalid", mcpText(`Error: Approval (${ap.id}) has unreadable result metadata.`, true));
    }
    return setFetch(parsed?.ok === true ? "completedOk" : "completedError", hub._toMcpResult(parsed));
  }
  return setFetch("completedError", mcpText(`Error: Approval (${ap.id}) is in state '${ap.status}' with no recorded result.`, true));
}

export async function enqueuePendingApproval(
  hub,
  {
    kind = "command",
    command,
    cwd = "",
    timeoutSec = 30,
    riskLevel,
    reason = "",
    matchedRules = [],
    argsMeta = {},
    ephemeralPayload,
    ephemeralExpiresAt = 0,
    pendingTaskGrant = null,
    extraMcpFields = {},
    message,
    mCtx = null,
  }
) {
  hub._ensureSchema();
  const now = Date.now();
  const expiresAt = Number(ephemeralExpiresAt) || now + APPROVAL_TTL_MS;
  if (!ephemeralPayload || typeof ephemeralPayload !== "object") {
    if (mCtx) mCtx.outcome = "error";
    return mcpText("Error: Missing immutable approval payload.", true);
  }
  const payloadJson = JSON.stringify(ephemeralPayload);
  const approvalId = `apr_${randomToken(6)}`;
  const displayCommand = String(command || "");
  const safeReason = redactSensitiveText(String(reason || "")).slice(0, 400);
  const matchedStr = JSON.stringify(matchedRules);
  const workspaceSig = hub._workspaceScopeSignature(hub._getKv("workspaces", []));
  const clientConnId = String(hub._getClientSocket()?.deserializeAttachment?.()?.connId || "");
  const storedMeta = {
    ...argsMeta,
    v: 2,
    kind,
    expiresAt,
    workspaceSig,
    clientConnId,
    displayComplete: argsMeta.displayComplete !== false,
  };
  const argsJson = JSON.stringify(storedMeta);
  const reviewRow = {
    id: approvalId,
    kind,
    args_json: argsJson,
    command: displayCommand,
    cwd,
    timeout_sec: timeoutSec,
    risk_level: riskLevel,
    reason: safeReason,
    matched_rules: matchedStr,
    status: "pending",
    created_at: now,
    started_at: null,
    resolved_at: null,
    deadline_at: expiresAt,
  };
  const reviewSnapshotJson = buildApprovalBindingSnapshot(reviewRow);
  const totalBytes = utf8ByteLength(payloadJson) + utf8ByteLength(reviewSnapshotJson);
  const fit = hub._ephemeralApprovals.canFit(totalBytes, now);
  if (!fit.ok) {
    if (mCtx) mCtx.outcome = "error";
    return mcpText(`Error: ${fit.error}`, true);
  }
  const putRes = hub._ephemeralApprovals.put(
    approvalId,
    { kind, connId: clientConnId, payloadJson, reviewSnapshotJson, expiresAt, byteSize: totalBytes },
    now
  );
  if (!putRes.ok) {
    if (mCtx) mCtx.outcome = "error";
    return mcpText(`Error: ${putRes.error}`, true);
  }
  try {
    await hub._persistEphemeralApproval(approvalId, {
      kind,
      connId: clientConnId,
      payloadJson,
      reviewSnapshotJson,
      expiresAt,
      byteSize: totalBytes,
    });
    hub.sql.exec(
      `INSERT INTO approvals (id, kind, args_json, command, cwd, timeout_sec, risk_level, reason, matched_rules, status, created_at, deadline_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)`,
      approvalId,
      kind,
      argsJson,
      displayCommand,
      cwd,
      timeoutSec,
      riskLevel,
      safeReason,
      matchedStr,
      now,
      expiresAt
    );
  } catch (err) {
    hub._ephemeralApprovals.delete(approvalId);
    throw err;
  }
  hub._activeApprovalCount = hub._activeApprovalCount >= 0 ? hub._activeApprovalCount + 1 : hub._getActiveApprovalCount();
  if (pendingTaskGrant) {
    storePendingTaskGrant(hub._tg, approvalId, { ...pendingTaskGrant, expiresAt });
    hub._scheduleTgPersist();
    await hub._flushTgPersist();
  }
  hub.sql.exec(
    `DELETE FROM approvals
     WHERE status NOT IN ('pending', 'executing')
       AND id NOT IN (SELECT id FROM approvals ORDER BY created_at DESC LIMIT 200)`
  );
  void hub._scheduleNextApprovalAlarm();
  const uiItem = formatApprovalForUi(reviewRow);
  hub._emitApproval(uiItem, reviewRow);
  if (mCtx) mCtx.outcome = "pending";
  return mcpText(
    JSON.stringify(
      {
        status: "APPROVAL_REQUIRED",
        outcome: "awaiting_fetch",
        do_not_resubmit: true,
        approval_id: approvalId,
        kind,
        risk_level: riskLevel,
        matched_rules: matchedRules,
        command: displayCommand,
        reason: safeReason,
        display_complete: storedMeta.displayComplete,
        expires_at: expiresAt,
        ...extraMcpFields,
        message,
      },
      null,
      2
    )
  );
}

export function notifyApprovalWaiters(hub, approvalId, payload) {
  const set = hub._approvalWaiters.get(approvalId);
  if (!set || set.size === 0) return;
  hub._approvalWaiters.delete(approvalId);
  for (const resolve of set) {
    try {
      resolve(payload);
    } catch {}
  }
}

export async function waitForApprovalResultImpl(hub, approvalId, timeoutMs = 25000) {
  const cleanId = String(approvalId || "").trim();
  if (!cleanId) {
    return { done: true, mcpResult: mcpText("Error: Missing approval_id.", true) };
  }
  hub._ensureSchema();
  hub._reconcileStaleApprovals();
  const rows = hub.sql.exec("SELECT status, result_json FROM approvals WHERE id = ?", cleanId).toArray();
  if (!rows.length) {
    return { done: true, mcpResult: mcpText(`Error: Unknown approval_id '${cleanId}'.`, true) };
  }
  const ap = rows[0];
  if (ap.status === "rejected") {
    return { done: true, mcpResult: mcpText(`Error: Operation (${cleanId}) was rejected in Web Console.`, true) };
  }
  if (ap.status === "expired") {
    return { done: true, mcpResult: mcpText(`Error: Operation (${cleanId}) expired before approval.`, true) };
  }
  if (ap.status === "executed" || ap.status === "error") {
    if (ap.result_json) {
      try {
        return { done: true, mcpResult: hub._toMcpResult(JSON.parse(ap.result_json)) };
      } catch {}
    }
    return {
      done: true,
      mcpResult: mcpText(`Error: Approval (${cleanId}) finished in '${ap.status}' without result.`, true),
    };
  }

  const waitMs = Math.max(500, Math.min(28000, Number(timeoutMs) || 25000));
  return await new Promise((resolve) => {
    let settled = false;
    let timer = null;
    const finish = (res) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      const set = hub._approvalWaiters.get(cleanId);
      if (set) {
        set.delete(finish);
        if (set.size === 0) hub._approvalWaiters.delete(cleanId);
      }
      resolve(res);
    };
    let set = hub._approvalWaiters.get(cleanId);
    if (!set) {
      set = new Set();
      hub._approvalWaiters.set(cleanId, set);
    }
    set.add(finish);
    timer = setTimeout(() => finish({ done: false }), waitMs);
  });
}

export function expirePendingApprovalRow(
  hub,
  ap,
  cleanId,
  errText = `Error: Operation (${cleanId}) expired before approval.`,
  resolvedAt = Date.now()
) {
  const cur = hub.sql.exec(
    "UPDATE approvals SET status = 'expired', resolved_at = ? WHERE id = ? AND status = 'pending'",
    resolvedAt,
    cleanId
  );
  if ((cur?.rowsWritten || 0) === 0) return false;
  recordApprovalDecision(hub._metrics, "expired");
  hub._persistMetrics(hub._metrics);
  hub._ephemeralApprovals.delete(cleanId);
  if (hub._activeApprovalCount > 0) hub._activeApprovalCount--;
  const uiAp = formatApprovalForUi({ ...ap, status: "expired", resolved_at: resolvedAt });
  hub._emitApproval(uiAp);
  notifyApprovalWaiters(hub, cleanId, {
    done: true,
    mcpResult: mcpText(errText, true),
  });
  return true;
}

export function rejectPendingApprovalRow(hub, ap, cleanId, errText, withResultJson = true, cause = "systemRejected") {
  const resolvedAt = Date.now();
  const cur = withResultJson
    ? hub.sql.exec(
        "UPDATE approvals SET status = 'rejected', result_json = ?, resolved_at = ? WHERE id = ? AND status = 'pending'",
        JSON.stringify({ ok: false, text: errText }),
        resolvedAt,
        cleanId
      )
    : hub.sql.exec(
        "UPDATE approvals SET status = 'rejected', resolved_at = ? WHERE id = ? AND status = 'pending'",
        resolvedAt,
        cleanId
      );
  if (cur.rowsWritten === 0) return false;
  recordApprovalDecision(hub._metrics, cause);
  hub._persistMetrics(hub._metrics);
  hub._ephemeralApprovals.delete(cleanId);
  if (hub._activeApprovalCount > 0) hub._activeApprovalCount--;
  const uiAp = formatApprovalForUi({ ...ap, status: "rejected", resolved_at: resolvedAt });
  hub._emitApproval(uiAp);
  notifyApprovalWaiters(hub, cleanId, {
    done: true,
    mcpResult: mcpText(errText, true),
  });
  return true;
}

export function settleApprovalRow(hub, ap, cleanId, rpcId, status, resultObj) {
  const resolvedAt = Date.now();
  hub._ephemeralApprovals.delete(cleanId);
  const cur = hub.sql.exec(
    "UPDATE approvals SET status = ?, result_json = ?, resolved_at = ? WHERE id = ? AND status = 'executing' AND COALESCE(rpc_id, '') = ?",
    status,
    capApprovalResultJson(resultObj),
    resolvedAt,
    cleanId,
    rpcId || ""
  );
  if ((cur?.rowsWritten || 0) === 0) return null;
  if (hub._activeApprovalCount > 0) hub._activeApprovalCount--;
  const uiAp = formatApprovalForUi({
    ...ap,
    status,
    resolved_at: resolvedAt,
  });
  hub._emitApproval(uiAp);
  notifyApprovalWaiters(hub, cleanId, { done: true, mcpResult: hub._toMcpResult(resultObj) });
  return uiAp;
}

export function recordApprovalAudit(hub, ap, resultObj, late = false) {
  const prefix = late ? `[迟到结果 / LATE RESULT after ${ap.status}] ` : "";
  if (ap.kind === "delete_file" || ap.kind === "edit_verify" || ap.kind === "batch_tools") {
    try {
      const spec = JSON.parse(ap.args_json || "{}");
      const toolName = ap.kind === "edit_verify" ? (spec.toolName || spec.name || "edit_file") : ap.kind;
      const toolArgs =
        ap.kind === "edit_verify"
          ? (spec.args || { path: spec.editSummary?.files?.[0] || "" })
          : spec;
      if (late) {
        hub._insertDiffRow({
          tool: toolName,
          filePath: resultObj?.meta?.filePath || toolArgs?.path || ap.command || toolName,
          diffText: `${prefix}${resultObj?.meta?.diff || String(resultObj?.text || "").slice(0, 2000)}`,
          checkpointId: resultObj?.meta?.checkpointId || "",
        });
      } else if (ap.kind !== "batch_tools") {
        hub._recordDiffIfPresent(toolName, toolArgs, resultObj);
      }
    } catch {}
  } else if (ap.kind === "external_tool") {
    try {
      const extArgs = JSON.parse(ap.args_json || "{}");
      const extPolicy = getEffectiveExternalPolicy(hub, extArgs.name) || {
        serverId: extArgs.serverId || "hub",
        engine: extArgs.engine || "external",
        mandatoryApproval: Boolean(extArgs.mandatoryApproval),
        redactArgs: Boolean(extArgs.redactArgs),
        requireApproval: true,
      };
      const isTaskAudit =
        extPolicy.engine === "project_test" &&
        isProjectTaskName(fallbackOriginalName(extArgs.name, extArgs.originalName || extPolicy.originalName));
      hub._recordExternalToolAudit(
        extArgs.name,
        isTaskAudit ? { projectTaskSummary: extArgs.projectTaskSummary } : (extArgs.args || {}),
        extPolicy,
        late ? { ...resultObj, text: `${prefix}${resultObj?.text || ""}` } : resultObj,
        Number(resultObj?.meta?.durationMs || 0)
      );
    } catch {}
  } else {
    hub._insertCommandAudit({
      id: `cmd_${randomToken(6)}`,
      command: `${prefix}${ap.command}`,
      cwd: ap.cwd || "",
      riskLevel: ap.risk_level,
      ok: Boolean(resultObj?.ok),
      ...(late ? { status: "late_result" } : {}),
      exitCode: resultObj?.meta?.exitCode ?? (resultObj?.ok ? 0 : -1),
      stdout: resultObj?.meta?.stdout ?? resultObj?.text ?? "",
      stderr: resultObj?.meta?.stderr ?? "",
      durationMs: resultObj?.meta?.durationMs ?? 0,
    });
  }
}

export function verifyApprovalPayloadBinding(ap, eph) {
  if (
    !eph ||
    typeof eph !== "object" ||
    eph.kind !== ap.kind ||
    typeof eph.payloadJson !== "string" ||
    !eph.payloadJson ||
    typeof eph.reviewSnapshotJson !== "string" ||
    !eph.reviewSnapshotJson
  ) {
    return { error: "Approval payload expired or unavailable (e.g. gateway restart or eviction); re-submit the tool call." };
  }
  const currentSnapshot = buildApprovalBindingSnapshot(ap);
  if (currentSnapshot !== eph.reviewSnapshotJson) {
    return { error: "Approval integrity check failed (review row or metadata tampered); execution aborted." };
  }
  let payload;
  try {
    payload = JSON.parse(eph.payloadJson);
  } catch {
    return { error: "Approval payload could not be parsed; execution aborted." };
  }
  if (!payload || typeof payload !== "object" || payload.kind !== ap.kind) {
    return { error: "Approval payload kind mismatch; execution aborted." };
  }
  return { payload };
}

function precheckSimpleMutation(c) {
  if (c.mode !== "readonly") return null;
  const p = c.payload;
  const tool = c.ap.kind === "command" ? "run_command" : c.ap.kind === "delete_file" ? "delete_file" : p.name;
  const toolArgs = c.ap.kind === "command" ? { command: p.command } : c.ap.kind === "delete_file" ? { path: p.path } : p.args || {};
  return roRej(c.hub, c.ap, c.id, tool, toolArgs);
}

const PRECHECK_BY_KIND = {
  command: precheckSimpleMutation,
  edit_verify: precheckSimpleMutation,
  delete_file: precheckSimpleMutation,
  async external_tool(c) {
    const { hub, ap, id, mode, connId, payload, meta, wantGrant, taskConsent, now } = c;
    const rej = (msg, err = msg) => rejectAp(hub, ap, id, msg, err);
    const pre = getEffectiveExternalPolicy(hub, payload.name);
    if (!pre) return rej(`Error: Tool '${payload.name}' was removed or renamed before execution.`, `Tool '${payload.name}' is no longer available`);
    if (pre.disabled) return rej(`Error: Tool '${payload.name}' was disabled before execution.`, `Tool '${payload.name}' is currently disabled`);
    if (payload.serverId && pre.serverId && payload.serverId !== pre.serverId) {
      return rej(`Error: Tool '${payload.name}' server ownership changed before execution.`, `Tool '${payload.name}' changed owner server`);
    }
    const expEng = payload.engine || "";
    const actEng = pre.engine || "external";
    if (expEng !== actEng) {
      return rej(`Error: Tool '${payload.name}' engine changed from '${expEng || "legacy"}' to '${actEng}' before execution.`, `Tool '${payload.name}' engine changed before execution`);
    }
    const expOrig = fallbackOriginalName(payload.name, payload.originalName);
    const actOrig = fallbackOriginalName(payload.name, pre.originalName);
    if (expOrig !== actOrig) {
      return rej(`Error: Tool '${payload.name}' originalName changed from '${expOrig}' to '${actOrig}' before execution.`, `Tool '${payload.name}' originalName changed before execution`);
    }
    if (!payload.mandatoryApproval && pre.mandatoryApproval) {
      return rej(`Error: Tool '${payload.name}' policy tightened to mandatory approval while pending; re-submit the tool call.`, `Tool '${payload.name}' policy tightened to mandatory approval`);
    }
    if (mode === "readonly" && !hub._isReadOnlyTool(payload.name)) {
      return rej(`Error: Gateway switched to readonly mode before execution of '${payload.name}'.`, "Gateway is currently in readonly mode");
    }
    const pc = await validateExternalExecutionPolicy(hub, payload.name, payload.args, pre, mode, true, taskConsent, wantGrant, payload, meta);
    if (!pc.ok) {
      return pc.rejectApproval ? rej(pc.message, pc.error) : failRes(pc.status || 409, pc.error);
    }
    if (expEng === "ego" || actEng === "ego") {
      const ledger = hub._getEgoTaskLedger();
      if (payload.taskId && ledger && ledger.taskId === payload.taskId && meta.requestedEpoch !== undefined && Number(meta.requestedEpoch) !== Number(ledger.epoch)) {
        return rej(
          `Error: Approval (${id}) was requested in stale task epoch ${meta.requestedEpoch} (current epoch=${ledger.epoch}); pre-handoff or outdated requests cannot execute.`,
          "Stale ego task epoch (pre-handoff or outdated request)"
        );
      }
    }
    c.extPolicy = pre;
    if (wantGrant && !verifyApprovalForTaskGrant(hub, ap, id, mode, connId, payload, pre, now)) {
      return failRes(409, "Grant changed");
    }
    return null;
  },
  batch_tools(c) {
    const { hub, ap, id, mode, payload, meta } = c;
    const rej = (msg, err = msg) => rejectAp(hub, ap, id, msg, err);
    const steps = Array.isArray(payload.steps) ? payload.steps : [];
    if (mode === "readonly") {
      const ro = roRej(hub, ap, id, "batch_tools", payload);
      if (ro) return ro;
    }
    const snapMap = new Map((Array.isArray(meta.stepPolicySnapshots) ? meta.stepPolicySnapshots : []).map((s) => [Number(s.stepIndex), s]));
    for (let i = 0; i < steps.length; i++) {
      const st = steps[i];
      if (st?.tool === "code_diagnostics") {
        const dc = hub._checkDiagnosticsDispatchPolicy(st.arguments || {}, mode);
        if (!dc.allowed) return rej(`Error: ${dc.reason}`, dc.reason);
      } else if (st?.tool === "hub_call" || (st?.tool && !BUILTIN_TOOL_NAMES.has(st.tool))) {
        const target = st.tool === "hub_call" ? String(st.arguments?.tool || "").trim() : st.tool;
        if (!target || BUILTIN_TOOL_NAMES.has(target)) return rej(`Error: Invalid external tool '${target}' in batch.`);
        const pre = getEffectiveExternalPolicy(hub, target);
        if (!pre || pre.disabled || pre.noBatch || requiresMandatoryApproval(pre)) {
          return rej(`Error: Tool '${target}' in batch was disabled, removed, or restricted before execution.`, `Tool '${target}' is not permitted in batch`);
        }
        const snap = snapMap.get(i);
        if (
          snap &&
          (snap.toolName !== target ||
            snap.serverId !== pre.serverId ||
            snap.engine !== pre.engine ||
            fallbackOriginalName(target, snap.originalName) !== fallbackOriginalName(target, pre.originalName) ||
            (!snap.mandatoryApproval && pre.mandatoryApproval))
        ) {
          return rej(`Error: Tool '${target}' in batch changed identity or policy before execution; re-submit the batch.`, `Tool '${target}' changed before execution`);
        }
      }
    }
    return null;
  },
};

const EXEC_BY_KIND = {
  async batch_tools(c) {
    const { hub, ap, apRow, id, rpcId, startedAt, payload, guard } = c;
    const execMs = hub._getApprovalExecutionTimeoutMs(ap);
    const ctx = {
      cancelled: false,
      timedOut: false,
      cancelReason: "",
      deadlineAt: startedAt + execMs,
      activeSteps: new Map(),
      expectedWorkspaceSig: guard.expectedWorkspaceSig,
      expectedConnId: guard.expectedConnId,
      requireSameConnId: guard.requireSameConnId,
      expectedStopEpoch: guard.expectedStopEpoch,
    };
    const cancel = (reason) => {
      if (ctx.cancelled) return;
      ctx.cancelled = true;
      ctx.cancelReason = reason || `Batch approval '${id}' cancelled`;
      hub._activeBatchRuns.delete(rpcId);
      cancelActiveBatchSteps(hub, ctx, ctx.cancelReason);
    };
    hub._activeBatchRuns.set(rpcId, cancel);
    const timer = setTimeout(() => {
      const msg = `Error: Batch approval '${id}' timed out after ${Math.round(execMs / 1000)}s`;
      ctx.timedOut = true;
      settleApprovalRow(hub, apRow, id, rpcId, "error", { ok: false, text: msg });
      cancel(msg);
    }, execMs);
    let res;
    try {
      res = await hub._executeBatchTools(payload, rpcId, ctx);
    } finally {
      clearTimeout(timer);
      hub._activeBatchRuns.delete(rpcId);
    }
    if (ctx.cancelled) {
      settleApprovalRow(hub, apRow, id, rpcId, "error", { ok: false, text: ctx.cancelReason || "Error: Batch approval cancelled or timed out." });
      c.earlyRes = failRes(409, ctx.cancelReason || "Approval timed out");
      return null;
    }
    return res;
  },
  async edit_verify({ hub, rpcId, payload, guard }) {
    const res = await hub._callClient(
      "tool_call",
      { name: payload.name, args: payload.args || {} },
      Math.max(getEditVerifyRpcTimeoutMs(payload?.args?.verify_timeout_sec), (Number(payload.timeoutSec) || 60) * 1000),
      rpcId,
      guard
    );
    hub._recordDiffIfPresent(payload.name, payload.args || {}, res);
    return res;
  },
  async delete_file({ hub, rpcId, payload, guard }) {
    const delArgs = { path: payload.path };
    const res = await hub._callClient("tool_call", { name: "delete_file", args: delArgs }, 45000, rpcId, guard);
    hub._recordDiffIfPresent("delete_file", delArgs, res);
    return res;
  },
  async external_tool({ hub, ap, id, rpcId, startedAt, payload, meta, guard, extPolicy, wantGrant, grant, taskConsent }) {
    const isEgo = extPolicy.engine === "ego" || payload.engine === "ego";
    const isMandatory = Boolean(extPolicy.mandatoryApproval || payload.mandatoryApproval || isEgo);
    const { __approvalContext: _dropOldCtx, ...baseToolArgs } =
      payload.args && typeof payload.args === "object" && !Array.isArray(payload.args) ? payload.args : {};
    const rpcTimeoutMs =
      extPolicy.engine === "project_test"
        ? 10_000
        : Math.max(45000, Math.min(Math.floor((Number(payload.timeoutSec) || 90) * 1000), 300_000));
    const nowTs = Date.now();
    // Deliver trusted approval proof ONLY via out-of-band top-level RPC envelope (clock-skew-safe).
    const isTask = extPolicy.engine === "project_test" && isProjectTaskName(fallbackOriginalName(payload.name, extPolicy.originalName));
    const approvalContext = isMandatory
      ? {
          approvalId: id,
          toolName: payload.name,
          serverId: extPolicy.serverId,
          engine: extPolicy.engine || (isEgo ? "ego" : "external"),
          taskId: typeof payload.taskId === "string" ? payload.taskId : "",
          requestedAt: Number(meta.requestedAt || ap.created_at || nowTs),
          approvedAt: startedAt,
          workerNow: nowTs,
          expiresAt: nowTs + rpcTimeoutMs,
          issuedTtlMs: rpcTimeoutMs,
          ...(isTask && taskConsent ? { projectTaskConsent: true } : {}),
          ...(meta.requestedEpoch !== undefined ? { requestedEpoch: Number(meta.requestedEpoch) } : {}),
          ...(meta.requestedHandoffSeq !== undefined ? { requestedHandoffSeq: Number(meta.requestedHandoffSeq) } : {}),
        }
      : null;
    const t0 = Date.now();
    const useGrant = Boolean(wantGrant && grant);
    const res = useGrant
      ? await executeTaskGrantInitialCall(hub, id, grant, baseToolArgs, rpcId, rpcTimeoutMs, startedAt, guard, approvalContext)
      : await hub._callClient("tool_call", { name: payload.name, args: baseToolArgs, ...(approvalContext ? { approvalContext } : {}) }, rpcTimeoutMs, rpcId, guard);
    if (isEgo && res?.meta?.egoTaskState) hub._updateEgoTaskLedger(res.meta.egoTaskState);
    const pt = extPolicy.engine === "project_test" ? `status=${parseProjectTestResult(res)?.status || "infra_error"}` : "";
    hub._recordExternalToolAudit(
      payload.name,
      isTask ? { projectTaskSummary: meta.projectTaskSummary } : baseToolArgs,
      extPolicy,
      res,
      Date.now() - t0,
      useGrant ? `[taskGrant init id=${id} tag=${grant.tag} seq=0/3${pt ? ` ${pt}` : ""}]` : (pt ? `[projectTest ${pt}]` : "")
    );
    return res;
  },
  command: ({ hub, ap, rpcId, payload, guard }) =>
    hub._executeShellAndRecord(payload.command, payload.cwd || "", payload.timeoutSec || 30, ap.risk_level, rpcId, payload.compact !== false, 0, guard),
};

export async function decideApprovalImpl(hub, id, decision, opts = {}) {
  const cleanId = String(id || "");
  if (!cleanId) return failRes(400, "Invalid approval id");
  if (opts && opts.taskGrant !== undefined && typeof opts.taskGrant !== "boolean") return failRes(400, "taskGrant must be boolean");
  const wantGrant = Boolean(opts?.taskGrant === true);
  if (wantGrant && decision !== "approve") return failRes(400, "taskGrant is only valid when approving");
  if (opts && opts.projectTaskConsent !== undefined && typeof opts.projectTaskConsent !== "boolean") return failRes(400, "projectTaskConsent must be boolean");
  const taskConsent = opts?.projectTaskConsent === true;
  if (taskConsent && decision !== "approve") return failRes(400, "projectTaskConsent is only valid when approving");
  hub._ensureKvLoaded();
  hub._reconcileStaleApprovals();
  const rows = hub.sql.exec("SELECT * FROM approvals WHERE id = ?", cleanId).toArray();
  if (!rows.length) return failRes(404, "Approval not found");
  const ap = rows[0];
  if (ap.status !== "pending") return failRes(409, `Already ${ap.status}`);

  if (decision === "reject") {
    if (!rejectPendingApprovalRow(hub, ap, cleanId, `Error: Operation (${cleanId}) was rejected in Web Console.`, false, "rejected")) {
      return failRes(409, "Approval already processed");
    }
    consumePendingTaskGrant(hub._tg, cleanId);
    return { ok: true, status: "rejected" };
  }
  if (decision !== "approve") return failRes(400, "Invalid decision");
  if (hub._isAutomationStopped()) return failRes(409, "[AUTOMATION STOPPED] Approvals cannot be executed while automation is stopped.");

  const now = Date.now();
  let meta = null;
  try {
    meta = ap.args_json ? JSON.parse(ap.args_json) : null;
  } catch {}
  if (!meta || typeof meta !== "object" || meta.v !== 2) {
    return rejectAp(hub, ap, cleanId, `Error: Legacy or unverifiable approval (${cleanId}) lacks immutable payload binding; execution refused. Re-submit the tool call.`, "Legacy or unverifiable approval (missing immutable binding); expired or unavailable");
  }
  if (Number.isFinite(Number(meta.expiresAt)) && now > Number(meta.expiresAt)) {
    expirePendingApprovalRow(hub, ap, cleanId, `Error: Operation (${cleanId}) expired before approval.`, now);
    return failRes(409, "Approval expired before execution");
  }
  const eph = hub._ephemeralApprovals.peek(cleanId, now);
  if (!eph) {
    return rejectAp(hub, ap, cleanId, `Error: Approval payload for (${cleanId}) expired or unavailable (e.g. gateway restart or eviction); re-submit the tool call.`, "Approval payload expired or unavailable");
  }
  const binding = verifyApprovalPayloadBinding(ap, eph);
  if (binding.error) return rejectAp(hub, ap, cleanId, `Error: ${binding.error}`, binding.error);

  const liveWsSig = hub._workspaceScopeSignature(hub._getKv("workspaces", []));
  if (typeof meta.workspaceSig === "string" && meta.workspaceSig !== liveWsSig) {
    return rejectAp(hub, ap, cleanId, `Error: Workspace configuration changed since approval (${cleanId}) was queued; re-submit under the current workspace.`, "Workspace policy changed before execution");
  }
  const connId = typeof meta.clientConnId === "string" ? meta.clientConnId : "";
  if (connId && String(hub._getClientSocket()?.deserializeAttachment?.()?.connId || "") !== connId) {
    return rejectAp(hub, ap, cleanId, `Error: Local client connection changed since approval (${cleanId}) was queued; re-submit the tool call.`, "Client connection changed before execution");
  }

  const mode = hub._getKv("mode", DEFAULT_GATEWAY_MODE);
  const payload = binding.payload;
  const guard = {
    expectedWorkspaceSig: typeof meta.workspaceSig === "string" ? meta.workspaceSig : liveWsSig,
    expectedConnId: connId,
    requireSameConnId: Boolean(connId),
    expectedStopEpoch: hub._getAutomationStop().epoch,
  };
  if (wantGrant && !verifyApprovalForTaskGrant(hub, ap, cleanId, mode, connId, payload, null, now)) {
    return failRes(409, "Grant ineligible");
  }

  const ctx = { hub, ap, id: cleanId, mode, connId, payload, meta, guard, wantGrant, taskConsent, now, extPolicy: null };
  const precheck = PRECHECK_BY_KIND[ap.kind];
  if (precheck) {
    const preErr = await precheck(ctx);
    if (preErr) return preErr;
  }

  const rpcId = `rpc_${randomToken(8)}`;
  const startedAt = Date.now();
  const execDeadlineAt = startedAt + hub._getApprovalExecutionTimeoutMs({ ...ap, started_at: startedAt });
  const cur = hub.sql.exec(
    "UPDATE approvals SET status = 'executing', started_at = ?, rpc_id = ?, deadline_at = ? WHERE id = ? AND status = 'pending'",
    startedAt,
    rpcId,
    execDeadlineAt,
    cleanId
  );
  if (cur.rowsWritten === 0) return failRes(409, "Approval already processed or executing");
  // Consume immutable ephemeral payload exactly once after CAS transition to 'executing'.
  hub._ephemeralApprovals.delete(cleanId);
  const grant = consumePendingTaskGrant(hub._tg, cleanId);
  recordApprovalDecision(hub._metrics, "approved", ap.kind === "external_tool" && Boolean(wantGrant && grant));
  hub._persistMetrics(hub._metrics);
  if (grant) {
    hub._scheduleTgPersist();
    await hub._flushTgPersist();
  }
  void hub._scheduleNextApprovalAlarm();
  hub._emitApproval(formatApprovalForUi({ ...ap, status: "executing", started_at: startedAt }));

  const apRow = { ...ap, started_at: startedAt, rpc_id: rpcId };
  Object.assign(ctx, { apRow, rpcId, startedAt, grant });
  try {
    const res = await (EXEC_BY_KIND[ap.kind] || EXEC_BY_KIND.command)(ctx);
    if (ctx.earlyRes) return ctx.earlyRes;
    if (!settleApprovalRow(hub, apRow, cleanId, rpcId, "executed", res)) {
      return failRes(409, "Approval already settled or timed out");
    }
    return { ok: true, httpStatus: 200, status: "executed", result: res };
  } catch (err) {
    if (!settleApprovalRow(hub, apRow, cleanId, rpcId, "error", { ok: false, text: `Error: ${err.message}` })) {
      return failRes(409, err.message);
    }
    if (ap.kind === "edit_verify") {
      hub._recordUnverifiedEditAudit(rpcId, payload.name || "edit_file", payload.args || {}, err?.message || "Approval execution interrupted");
    }
    return failRes(500, err.message);
  }
}
