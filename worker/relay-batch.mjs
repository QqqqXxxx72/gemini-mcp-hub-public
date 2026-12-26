// Composite batch_tools validation, step orchestration, and 38s background job escalation for RelayHub.

import { DEFAULT_GATEWAY_MODE, requiresMandatoryApproval } from "../shared/operation-policy.mjs";
import { retainLogText } from "./relay-retention.mjs";
import { assessCommandRisk } from "../shared/risk.mjs";
import { containsSensitiveCredential } from "../shared/sensitive.mjs";
import {
  clampCommandTimeoutSec,
  computeBatchExecutionBudgetMs,
  computeBatchTimeoutSec,
  getBatchStepRpcTimeoutMs,
  getBatchStepTimeoutSec,
} from "../shared/timeouts.mjs";
import { randomToken } from "./crypto.mjs";

export const UNVERIFIED_WRITE_TOOLS = new Set(["edit_file", "edit_files_batch", "write_file", "delete_file"]);

export function cancelActiveBatchSteps(hub, execCtx, reason) {
  for (const [stepRpcId, info] of execCtx.activeSteps.entries()) {
    const entry = hub.pendingRpc.get(stepRpcId);
    if (entry) {
      if (entry.escalateTimer) clearTimeout(entry.escalateTimer);
      if (entry.timer) clearTimeout(entry.timer);
      hub.pendingRpc.delete(stepRpcId);
      hub._sendCancelToClient(entry.ws, stepRpcId);
      entry.reject(new Error(reason));
    }
    if (info?.toolName && UNVERIFIED_WRITE_TOOLS.has(info.toolName)) {
      hub._recordUnverifiedEditAudit(stepRpcId, info.toolName, info.args || {}, reason);
    }
  }
  execCtx.activeSteps.clear();
}

export function normalizeAndPlanBatch({
  rawSteps,
  mode,
  execMode,
  extPolicies,
  extModes,
  builtinNames,
  getEffectiveExternalPolicy,
  checkDiagnosticsPolicy = null,
}) {
  const riskOrder = { safe: 0, moderate: 1, medium: 2, high: 3 };
  const normalizedSteps = [];
  const stepBudgetSecs = [];
  const stepRpcTimeoutMsList = [];
  let needsApproval = false;
  let highestRisk = "safe";
  const matchedSet = new Set();

  for (let i = 0; i < rawSteps.length; i++) {
    const raw = rawSteps[i] && typeof rawSteps[i] === "object" && !Array.isArray(rawSteps[i]) ? rawSteps[i] : {};
    const stepTool = String(raw.tool || raw.name || "").trim();
    const stepArgs = raw.arguments && typeof raw.arguments === "object" && !Array.isArray(raw.arguments) ? raw.arguments : {};
    const stepId = typeof raw.id === "string" ? raw.id.slice(0, 64) : "";
    if (!stepTool) {
      return { errorText: `Error: batch_tools step ${i + 1} missing 'tool'.` };
    }
    if (stepTool === "batch_tools") {
      return { errorText: `Error: Nested batch_tools is forbidden (step ${i + 1}).` };
    }

    if (Object.prototype.hasOwnProperty.call(stepArgs, "__approvalContext")) {
      return {
        errorText: `Error: batch_tools pre-flight rejected — step ${i + 1} (${stepTool}) contains forbidden reserved parameter '__approvalContext'.`,
      };
    }
    let stepPolicy = null;
    if (stepTool === "hub_call") {
      if (
        Object.prototype.hasOwnProperty.call(stepArgs, "__approvalContext") ||
        (stepArgs.arguments &&
          typeof stepArgs.arguments === "object" &&
          !Array.isArray(stepArgs.arguments) &&
          Object.prototype.hasOwnProperty.call(stepArgs.arguments, "__approvalContext"))
      ) {
        return {
          errorText: `Error: batch_tools pre-flight rejected — step ${i + 1} (hub_call) contains forbidden reserved parameter '__approvalContext'.`,
        };
      }
      if (
        stepArgs.approval_id ||
        (stepArgs.arguments && typeof stepArgs.arguments === "object" && stepArgs.arguments.approval_id)
      ) {
        return {
          errorText: `Error: batch_tools pre-flight rejected — step ${i + 1} (hub_call) cannot pass 'approval_id' inside batch_tools.`,
        };
      }
      const targetTool = String(stepArgs.tool || "").trim();
      if (!targetTool || builtinNames.has(targetTool)) {
        return {
          errorText: `Error: batch_tools pre-flight rejected — step ${i + 1} (hub_call) target '${targetTool}' is not a valid external hub tool.`,
        };
      }
      stepPolicy = getEffectiveExternalPolicy(targetTool, extPolicies, extModes);
      if (!stepPolicy) {
        return { errorText: `Error: Unknown external tool '${targetTool}' at batch_tools step ${i + 1} (hub_call).` };
      }
      if (stepPolicy.disabled) {
        return {
          errorText: `Error: batch_tools pre-flight rejected — tool '${targetTool}' (step ${i + 1} via hub_call) is disabled in Web Console.`,
        };
      }
      if (stepPolicy.noBatch || requiresMandatoryApproval(stepPolicy)) {
        return {
          errorText: `Error: batch_tools pre-flight rejected — tool '${targetTool}' (step ${i + 1} via hub_call) requires individual human-approved execution and cannot be batched.`,
        };
      }
      if (mode === "auto" && stepPolicy.requireApproval) {
        needsApproval = true;
        if ((riskOrder.moderate || 1) > (riskOrder[highestRisk] || 0)) highestRisk = "moderate";
        matchedSet.add(`external:${stepPolicy.serverId || "hub"}`);
      }
    } else if (stepTool === "code_diagnostics" && typeof checkDiagnosticsPolicy === "function") {
      const diagCheck = checkDiagnosticsPolicy(stepArgs);
      if (!diagCheck?.allowed) {
        return {
          errorText: `Error: batch_tools pre-flight rejected — step ${i + 1} (code_diagnostics): ${diagCheck?.reason || "blocked"}`,
        };
      }
    }
    if (stepTool === "run_command") {
      const cmdStr = String(stepArgs.command || "");
      const cwdStr = String(stepArgs.cwd || "");
      if (containsSensitiveCredential(cmdStr) || containsSensitiveCredential(cwdStr)) {
        return {
          errorText: `Error: batch_tools pre-flight rejected — step ${i + 1} (run_command) contains plaintext credential; use environment or secret references (e.g. $VAR, \${VAR}, %VAR%, $env:VAR).`,
        };
      }
      const { riskLevel, matchedRules } = assessCommandRisk(cmdStr, stepArgs.risk_level || "safe");
      if (mode === "auto" && riskLevel !== "safe") {
        needsApproval = true;
        if ((riskOrder[riskLevel] || 0) > (riskOrder[highestRisk] || 0)) highestRisk = riskLevel;
        for (const r of matchedRules || []) matchedSet.add(r);
      }
    } else if (stepTool === "delete_file") {
      const rawPath = String(stepArgs.path || "").trim();
      if (rawPath && rawPath !== "." && rawPath !== "./" && rawPath !== ".\\" && mode === "auto") {
        needsApproval = true;
        highestRisk = "high";
        matchedSet.add("destructive_delete");
      }
    } else if (
      (stepTool === "edit_file" || stepTool === "edit_files_batch") &&
      typeof stepArgs.verify === "string" &&
      stepArgs.verify.trim()
    ) {
      if (containsSensitiveCredential(stepArgs.verify) || containsSensitiveCredential(stepArgs.verify_cwd || "")) {
        return {
          errorText: `Error: batch_tools pre-flight rejected — step ${i + 1} (${stepTool}) verify command contains plaintext credential; use environment or secret references.`,
        };
      }
      const { riskLevel, matchedRules } = assessCommandRisk(stepArgs.verify, "safe");
      if (mode === "auto" && riskLevel !== "safe") {
        needsApproval = true;
        if ((riskOrder[riskLevel] || 0) > (riskOrder[highestRisk] || 0)) highestRisk = riskLevel;
        for (const r of matchedRules || []) matchedSet.add(r);
      }
    } else if (!builtinNames.has(stepTool)) {
      stepPolicy = getEffectiveExternalPolicy(stepTool, extPolicies, extModes);
      if (!stepPolicy) {
        return { errorText: `Error: Unknown tool '${stepTool}' at batch_tools step ${i + 1}.` };
      }
      if (stepPolicy.disabled) {
        return {
          errorText: `Error: batch_tools pre-flight rejected — tool '${stepTool}' (step ${i + 1}) is disabled in Web Console.`,
        };
      }
      if (stepPolicy.noBatch || requiresMandatoryApproval(stepPolicy)) {
        return {
          errorText: `Error: batch_tools pre-flight rejected — tool '${stepTool}' (step ${i + 1}) requires individual human-approved execution and cannot be batched.`,
        };
      }
      if (mode === "auto" && stepPolicy.requireApproval) {
        needsApproval = true;
        if ((riskOrder.moderate || 1) > (riskOrder[highestRisk] || 0)) highestRisk = "moderate";
        matchedSet.add(`external:${stepPolicy.serverId || "hub"}`);
      }
    }

    stepBudgetSecs.push(getBatchStepTimeoutSec(stepTool, stepArgs, stepPolicy));
    stepRpcTimeoutMsList.push(getBatchStepRpcTimeoutMs(stepTool, stepArgs, stepPolicy));
    normalizedSteps.push({ tool: stepTool, arguments: stepArgs, id: stepId });
  }

  const batchTimeoutSec = computeBatchTimeoutSec(stepBudgetSecs, execMode);
  const batchExecutionTimeoutMs = computeBatchExecutionBudgetMs(stepRpcTimeoutMsList, execMode);
  return {
    normalizedSteps,
    needsApproval,
    highestRisk,
    matchedRules: [...matchedSet],
    batchTimeoutSec,
    batchExecutionTimeoutMs,
  };
}

export async function runBatchToolsExecution(hub, spec, customRpcId = "", execCtx = null, builtinNames) {
  const steps = Array.isArray(spec?.steps) ? spec.steps : [];
  const execMode = spec?.mode === "parallel" ? "parallel" : "sequential";
  const stopOnError = spec?.stopOnError !== false;

  const getRemainingMs = () => (execCtx?.deadlineAt ? execCtx.deadlineAt - Date.now() : Infinity);

  const clampStepTimeoutMs = (baseMs) => {
    const rem = getRemainingMs();
    if (!Number.isFinite(rem)) return baseMs;
    if (rem <= 0) {
      if (execCtx) {
        execCtx.timedOut = true;
        execCtx.cancelled = true;
        if (!execCtx.cancelReason) execCtx.cancelReason = "Batch job execution deadline exceeded";
      }
      throw new Error(execCtx?.cancelReason || "Batch job execution deadline exceeded");
    }
    return Math.max(1, Math.min(baseMs, Math.floor(rem)));
  };

  const expectedWorkspaceSig =
    execCtx && typeof execCtx.expectedWorkspaceSig === "string"
      ? execCtx.expectedWorkspaceSig
      : typeof hub._workspaceScopeSignature === "function"
        ? hub._workspaceScopeSignature(hub._getKv("workspaces", []))
        : "";
  const expectedConnId =
    execCtx && typeof execCtx.expectedConnId === "string"
      ? execCtx.expectedConnId
      : String(hub._getClientSocket?.()?.deserializeAttachment?.()?.connId || "");
  const requireSameConnId = Boolean(execCtx?.requireSameConnId);
  const expectedStopEpoch =
    execCtx && execCtx.expectedStopEpoch !== undefined
      ? Number(execCtx.expectedStopEpoch)
      : typeof hub._getAutomationStop === "function"
        ? Number(hub._getAutomationStop().epoch)
        : undefined;

  const checkDispatchScope = (toolName) => {
    if (typeof hub._isAutomationStopped === "function" && hub._isAutomationStopped()) {
      return "Error: [AUTOMATION STOPPED] Emergency stop activated during batch execution; aborting remaining step.";
    }
    if (
      expectedStopEpoch !== undefined &&
      typeof hub._getAutomationStop === "function" &&
      Number(hub._getAutomationStop().epoch) !== expectedStopEpoch
    ) {
      return "Error: [AUTOMATION STOPPED] Stop epoch changed during batch execution; aborting remaining step.";
    }
    if (typeof hub._workspaceScopeSignature === "function" && expectedWorkspaceSig !== "") {
      const liveWsSig = hub._workspaceScopeSignature(hub._getKv("workspaces", []));
      if (liveWsSig !== expectedWorkspaceSig) {
        return "Error: Workspace policy changed during batch execution; aborting remaining step.";
      }
    }
    const mustPinConn = requireSameConnId || !hub._isReadOnlyTool(toolName);
    if (mustPinConn && expectedConnId) {
      const liveConnId = String(hub._getClientSocket?.()?.deserializeAttachment?.()?.connId || "");
      if (liveConnId !== expectedConnId) {
        return "Error: Local client connection changed during batch execution; aborting remaining step.";
      }
    }
    return "";
  };

  const makeGuard = (toolName) => ({
    expectedWorkspaceSig,
    expectedConnId,
    requireSameConnId: requireSameConnId || !hub._isReadOnlyTool(toolName),
    ...(expectedStopEpoch !== undefined ? { expectedStopEpoch } : {}),
  });

  const callTrackedStepRpc = async (toolName, toolArgs, timeoutMs, stepRpcId) => {
    if (execCtx?.cancelled) {
      throw new Error(execCtx.cancelReason || "Batch job cancelled");
    }
    const scopeErr = checkDispatchScope(toolName);
    if (scopeErr) {
      throw new Error(scopeErr);
    }
    const effectiveTimeoutMs = clampStepTimeoutMs(timeoutMs);
    const guard = makeGuard(toolName);
    if (execCtx) {
      execCtx.activeSteps.set(stepRpcId, { toolName, args: toolArgs });
    }
    try {
      try {
        return await hub._callClient("tool_call", { name: toolName, args: toolArgs }, effectiveTimeoutMs, stepRpcId, guard);
      } catch (err) {
        if (
          !execCtx?.cancelled &&
          !requireSameConnId &&
          getRemainingMs() > 0 &&
          err &&
          String(err.message || "").includes("Local client disconnected") &&
          hub._isReadOnlyTool(toolName)
        ) {
          const ws = await hub._waitForClientReady(
            Math.min(hub._clientReadyWaitMs || 3500, Math.max(1, Math.floor(getRemainingMs())))
          );
          if (ws && ws.deserializeAttachment()?.ready && !execCtx?.cancelled) {
            const liveWsSig =
              typeof hub._workspaceScopeSignature === "function"
                ? hub._workspaceScopeSignature(hub._getKv("workspaces", []))
                : "";
            if (expectedWorkspaceSig !== "" && liveWsSig !== expectedWorkspaceSig) {
              throw new Error("Error: Workspace policy changed before read-only retry; aborting step.");
            }
            const retryTimeoutMs = clampStepTimeoutMs(timeoutMs);
            return await hub._callClient(
              "tool_call",
              { name: toolName, args: toolArgs },
              retryTimeoutMs,
              stepRpcId,
              { expectedWorkspaceSig, expectedConnId: "", requireSameConnId: false }
            );
          }
        }
        throw err;
      }
    } finally {
      execCtx?.activeSteps.delete(stepRpcId);
    }
  };

  const runStep = async (st, idx) => {
    if (execCtx?.cancelled) {
      throw new Error(execCtx.cancelReason || "Batch job cancelled");
    }
    const toolName = String(st.tool || "");
    const toolArgs = st.arguments && typeof st.arguments === "object" && !Array.isArray(st.arguments) ? st.arguments : {};
    const stepRpcId = customRpcId ? `${customRpcId}_${idx}` : `rpc_${randomToken(8)}`;

    const liveMode = hub._getKv("mode", DEFAULT_GATEWAY_MODE);
    if (toolName === "hub_call") {
      if (
        Object.prototype.hasOwnProperty.call(toolArgs, "__approvalContext") ||
        (toolArgs.arguments &&
          typeof toolArgs.arguments === "object" &&
          !Array.isArray(toolArgs.arguments) &&
          Object.prototype.hasOwnProperty.call(toolArgs.arguments, "__approvalContext"))
      ) {
        return { ok: false, text: "Error: Rejected forbidden reserved parameter '__approvalContext' in hub_call." };
      }
      if (
        toolArgs.approval_id ||
        (toolArgs.arguments && typeof toolArgs.arguments === "object" && toolArgs.arguments.approval_id)
      ) {
        return { ok: false, text: "Error: hub_call inside batch_tools cannot accept 'approval_id'." };
      }
      const targetTool = String(toolArgs.tool || "").trim();
      if (!targetTool || builtinNames.has(targetTool)) {
        return { ok: false, text: `Error: '${targetTool}' is not a valid external hub tool name.` };
      }
      const policy = hub._getEffectiveExternalPolicy(targetTool);
      if (!policy) {
        return { ok: false, text: `Error: Unknown external tool '${targetTool}'.` };
      }
      if (policy.disabled) {
        return { ok: false, text: `Error: Tool '${targetTool}' is currently disabled in Web Console.` };
      }
      if (policy.noBatch || requiresMandatoryApproval(policy)) {
        return { ok: false, text: `Error: Tool '${targetTool}' cannot be executed inside batch_tools.` };
      }
      if (liveMode === "readonly" && !hub._isReadOnlyTool(targetTool)) {
        return { ok: false, text: `Error: [READ-ONLY LOCKED] External tool '${targetTool}' is blocked in readonly mode.` };
      }
      const targetArgs =
        toolArgs.arguments && typeof toolArgs.arguments === "object" && !Array.isArray(toolArgs.arguments)
          ? { ...toolArgs.arguments }
          : {};
      if (toolArgs.reason && !targetArgs.reason) targetArgs.reason = String(toolArgs.reason);
      const timeoutMs = getBatchStepRpcTimeoutMs(targetTool, targetArgs, policy);
      const t0 = Date.now();
      const res = await callTrackedStepRpc(targetTool, targetArgs, timeoutMs, stepRpcId);
      hub._recordExternalToolAudit(targetTool, targetArgs, policy, res, Date.now() - t0);
      hub._recordDiffIfPresent(targetTool, targetArgs, res);
      return res;
    }

    if (liveMode === "readonly") {
      const ro = hub._isWriteBlockedInReadonly(toolName, toolArgs);
      if (ro.blocked) {
        return { ok: false, text: `Error: [READ-ONLY LOCKED] ${ro.reason}` };
      }
    }

    if (toolName === "run_command") {
      const scopeErr = checkDispatchScope("run_command");
      if (scopeErr) return { ok: false, text: scopeErr };
      const command = String(toolArgs.command || "");
      const cwd = String(toolArgs.cwd || "");
      if (containsSensitiveCredential(command) || containsSensitiveCredential(cwd)) {
        return {
          ok: false,
          text: "Error: Rejected run_command containing plaintext credential; use environment or secret references.",
        };
      }
      const baseTimeoutSec = clampCommandTimeoutSec(toolArgs.timeout_sec);
      const effectiveTimeoutMs = clampStepTimeoutMs((baseTimeoutSec + 10) * 1000);
      const timeoutSec = Math.max(1, Math.min(baseTimeoutSec, Math.ceil(effectiveTimeoutMs / 1000)));
      const { riskLevel } = assessCommandRisk(command, toolArgs.risk_level || "safe");
      if (execCtx) execCtx.activeSteps.set(stepRpcId, { toolName, args: toolArgs });
      try {
        return await hub._executeShellAndRecord(
          command,
          cwd,
          timeoutSec,
          riskLevel,
          stepRpcId,
          toolArgs.compact !== false,
          effectiveTimeoutMs,
          makeGuard("run_command")
        );
      } finally {
        execCtx?.activeSteps.delete(stepRpcId);
      }
    }

    if ((toolName === "edit_file" || toolName === "edit_files_batch") && typeof toolArgs.verify === "string" && toolArgs.verify.trim()) {
      if (containsSensitiveCredential(toolArgs.verify) || containsSensitiveCredential(toolArgs.verify_cwd || "")) {
        return {
          ok: false,
          text: `Error: Rejected ${toolName} verify command containing plaintext credential; use environment or secret references.`,
        };
      }
    }

    if (toolName === "delete_file") {
      const res = await callTrackedStepRpc("delete_file", toolArgs, 45000, stepRpcId);
      hub._recordDiffIfPresent("delete_file", toolArgs, res);
      return res;
    }

    if (builtinNames.has(toolName)) {
      const stepTimeoutMs = getBatchStepRpcTimeoutMs(toolName, toolArgs, null);
      let effectiveArgs = toolArgs;
      if (toolName === "code_diagnostics") {
        const liveMode = hub._getKv("mode", DEFAULT_GATEWAY_MODE);
        if (typeof hub._checkDiagnosticsDispatchPolicy === "function") {
          const diagCheck = hub._checkDiagnosticsDispatchPolicy(toolArgs, liveMode);
          if (!diagCheck?.allowed) {
            return { ok: false, text: `Error: ${diagCheck?.reason || "code_diagnostics blocked"}` };
          }
        }
        const { __readonlyMode: _ignoredRo, ...cleanArgs } = toolArgs || {};
        effectiveArgs = cleanArgs;
      }
      const res = await callTrackedStepRpc(toolName, effectiveArgs, stepTimeoutMs, stepRpcId);
      hub._recordDiffIfPresent(toolName, toolArgs, res);
      return res;
    }

    const policy = hub._getEffectiveExternalPolicy(toolName);
    if (!policy) {
      return { ok: false, text: `Error: Unknown tool '${toolName}'.` };
    }
    if (policy.disabled) {
      return { ok: false, text: `Error: Tool '${toolName}' is currently disabled in Web Console.` };
    }
    if (policy.noBatch || requiresMandatoryApproval(policy)) {
      return { ok: false, text: `Error: Tool '${toolName}' cannot be executed inside batch_tools.` };
    }
    if (liveMode === "readonly" && !hub._isReadOnlyTool(toolName)) {
      return { ok: false, text: `Error: [READ-ONLY LOCKED] External tool '${toolName}' is blocked in readonly mode.` };
    }
    if (Object.prototype.hasOwnProperty.call(toolArgs || {}, "__approvalContext")) {
      return { ok: false, text: `Error: Rejected forbidden reserved parameter '__approvalContext' on '${toolName}'.` };
    }
    const cleanToolArgs = toolArgs || {};
    const timeoutMs = getBatchStepRpcTimeoutMs(toolName, cleanToolArgs, policy);
    const t0 = Date.now();
    const res = await callTrackedStepRpc(toolName, cleanToolArgs, timeoutMs, stepRpcId);
    hub._recordExternalToolAudit(toolName, cleanToolArgs, policy, res, Date.now() - t0);
    hub._recordDiffIfPresent(toolName, cleanToolArgs, res);
    return res;
  };

  const results = new Array(steps.length);
  if (execMode === "parallel" && steps.length > 1) {
    const all = await Promise.all(
      steps.map((st, idx) =>
        runStep(st, idx).catch((err) => ({ ok: false, text: `Error: ${err.message}` }))
      )
    );
    for (let i = 0; i < all.length; i++) results[i] = all[i];
  } else {
    for (let i = 0; i < steps.length; i++) {
      if (execCtx?.cancelled) break;
      try {
        results[i] = await runStep(steps[i], i);
      } catch (err) {
        results[i] = { ok: false, text: `Error: ${err.message}` };
      }
      if (execCtx?.cancelled) break;
      if (!results[i]?.ok && stopOnError) break;
    }
  }

  const textParts = [];
  const extraImages = [];
  let anyError = false;
  for (let i = 0; i < steps.length; i++) {
    const st = steps[i];
    const r = results[i];
    const label = st.id ? `${st.tool}#${st.id}` : st.tool;
    if (!r) {
      textParts.push(`===== [${i + 1}/${steps.length}] ${label} (SKIPPED) =====`);
      continue;
    }
    if (!r.ok) anyError = true;
    textParts.push(`===== [${i + 1}/${steps.length}] ${label} (${r.ok ? "OK" : "ERROR"}) =====\n${String(r.text || "")}`);
    if (Array.isArray(r.content)) {
      for (const blk of r.content) {
        if (blk && blk.type === "image" && extraImages.length < 3) {
          extraImages.push(blk);
        }
      }
    }
  }
  const combinedText = retainLogText({
    text: textParts.join("\n\n"),
    maxChars: 240000,
    capLabel: "240000 UTF-16 code units batch output cap",
  });
  return {
    ok: !anyError && !execCtx?.cancelled,
    text: combinedText,
    content: [{ type: "text", text: combinedText }, ...extraImages],
  };
}

export async function runBatchWithEscalation(
  hub,
  spec,
  escalateMs,
  defaultEscalateMs,
  totalTimeoutSec,
  builtinNames,
  opts = {}
) {
  const cleanEsc = Number(escalateMs);
  const effectiveEscalateMs =
    Number.isFinite(cleanEsc) && cleanEsc > 0 ? Math.max(20, Math.min(cleanEsc, 55000)) : defaultEscalateMs;
  const rawExecutionMs =
    opts && Number.isFinite(Number(opts.executionTimeoutMs)) && Number(opts.executionTimeoutMs) > 0
      ? Number(opts.executionTimeoutMs)
      : Number(totalTimeoutSec || 60) * 1000;
  const maxTimeoutMs = Math.max(45000, Math.min(Math.ceil(rawExecutionMs), 3_600_000));
  const startedAt = Date.now();
  const deadlineAt = startedAt + maxTimeoutMs;

  const execCtx = {
    cancelled: false,
    timedOut: false,
    cancelReason: "",
    deadlineAt,
    activeSteps: new Map(),
  };

  if (maxTimeoutMs <= effectiveEscalateMs) {
    const syncTimer = setTimeout(() => {
      if (execCtx.cancelled) return;
      execCtx.timedOut = true;
      execCtx.cancelled = true;
      execCtx.cancelReason = `Batch execution timed out after ${Math.round(maxTimeoutMs / 1000)}s`;
      cancelActiveBatchSteps(hub, execCtx, execCtx.cancelReason);
    }, maxTimeoutMs);
    try {
      const res = await runBatchToolsExecution(hub, spec, "", execCtx, builtinNames);
      return { escalated: false, res };
    } finally {
      clearTimeout(syncTimer);
    }
  }

  const batchRpcId = `brpc_${randomToken(8)}`;
  const jobId = `job_${randomToken(6)}`;
  const steps = Array.isArray(spec?.steps) ? spec.steps : [];
  const jobSummary = `batch_tools (${steps.length} steps): ${steps.map((s) => s.tool).join(" -> ")}`.slice(0, 300);

  let escTimer = null;
  let deadlineTimer = null;

  const clearTimers = () => {
    if (escTimer) {
      clearTimeout(escTimer);
      escTimer = null;
    }
    if (deadlineTimer) {
      clearTimeout(deadlineTimer);
      deadlineTimer = null;
    }
  };

  const cancelBatch = (reason) => {
    if (execCtx.cancelled) return;
    execCtx.cancelled = true;
    execCtx.cancelReason = reason || `Job '${jobId}' cancelled`;
    clearTimers();
    hub._activeBatchRuns.delete(batchRpcId);
    cancelActiveBatchSteps(hub, execCtx, execCtx.cancelReason);
  };

  hub._activeBatchRuns.set(batchRpcId, cancelBatch);

  return await new Promise((resolve) => {
    let outerSettled = false;
    let escalated = false;

    deadlineTimer = setTimeout(() => {
      const timeoutReason = `Batch job '${jobId}' timed out after ${Math.round(maxTimeoutMs / 1000)}s`;
      execCtx.timedOut = true;
      cancelBatch(timeoutReason);
      const errPayload = { ok: false, text: `Error: ${timeoutReason}` };
      if (!escalated) {
        if (!outerSettled) {
          outerSettled = true;
          resolve({ escalated: false, res: errPayload });
        }
        return;
      }
      hub._finalizeEscalatedJob(jobId, batchRpcId, "error", errPayload, null);
    }, maxTimeoutMs);

    escTimer = setTimeout(() => {
      escTimer = null;
      if (outerSettled || execCtx.cancelled) return;
      escalated = true;
      const now = hub._insertRunningJob({
        jobId,
        rpcId: batchRpcId,
        toolName: "batch_tools",
        summary: jobSummary,
        startedAt,
        maxTimeoutMs,
      });
      outerSettled = true;
      resolve({ escalated: true, jobId, elapsedMs: now - startedAt });
    }, effectiveEscalateMs);

    const batchPromise = runBatchToolsExecution(hub, spec, batchRpcId, execCtx, builtinNames)
      .then((res) => {
        clearTimers();
        hub._activeBatchRuns.delete(batchRpcId);
        if (execCtx.cancelled) {
          if (!outerSettled) {
            outerSettled = true;
            resolve({ escalated: false, res: { ok: false, text: `Error: ${execCtx.cancelReason}` } });
          }
          return;
        }
        if (!escalated) {
          outerSettled = true;
          resolve({ escalated: false, res });
          return;
        }
        hub._finalizeEscalatedJob(jobId, batchRpcId, res?.ok ? "completed" : "error", res, null);
      })
      .catch((err) => {
        clearTimers();
        hub._activeBatchRuns.delete(batchRpcId);
        if (execCtx.cancelled) {
          if (!outerSettled) {
            outerSettled = true;
            resolve({ escalated: false, res: { ok: false, text: `Error: ${execCtx.cancelReason}` } });
          }
          return;
        }
        const errPayload = { ok: false, text: `Error: ${err?.message || "batch_tools failed"}` };
        if (!escalated) {
          outerSettled = true;
          resolve({ escalated: false, res: errPayload });
          return;
        }
        hub._finalizeEscalatedJob(jobId, batchRpcId, "error", errPayload, null);
      });

    hub.ctx?.waitUntil?.(batchPromise);
  });
}
