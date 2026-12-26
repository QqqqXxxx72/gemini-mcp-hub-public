// Shared timeout and safety-margin calculations for verify commands, RPC calls, approvals, and batch_tools.

export const MIN_BUILTIN_RPC_TIMEOUT_MS = 45_000;
export const CMD_TIMEOUT_DEFAULT_SEC = 30;
export const CMD_TIMEOUT_MAX_SEC = 300;
export const CMD_TIMEOUT_MARGIN_SEC = 10;

export const VERIFY_TIMEOUT_DEFAULT_SEC = 45;
export const VERIFY_TIMEOUT_MAX_SEC = 180;
export const VERIFY_TIMEOUT_APPROVAL_MARGIN_SEC = 15;
export const VERIFY_TIMEOUT_RPC_MARGIN_SEC = 20;

export const MAX_BATCH_APPROVAL_TIMEOUT_SEC = 3600;
export const MAX_BATCH_EXECUTION_TIMEOUT_MS = MAX_BATCH_APPROVAL_TIMEOUT_SEC * 1000;
export const BATCH_BUDGET_MARGIN_SEC = 15;

export function clampCommandTimeoutSec(raw) {
  const n = Number(raw);
  const base = Number.isFinite(n) && n > 0 ? n : CMD_TIMEOUT_DEFAULT_SEC;
  return Math.max(1, Math.min(base, CMD_TIMEOUT_MAX_SEC));
}

export function clampVerifyTimeoutSec(raw) {
  const n = Number(raw);
  const base = Number.isFinite(n) && n > 0 ? n : VERIFY_TIMEOUT_DEFAULT_SEC;
  return Math.max(1, Math.min(base, VERIFY_TIMEOUT_MAX_SEC));
}

export function clampDiagnosticsTimeoutSec(raw) {
  const n = Number(raw);
  return Math.max(1, Math.min(Number.isFinite(n) && n > 0 ? n : 60, 120));
}

export function getEditVerifyApprovalTimeoutSec(verifyTimeoutSec) {
  return clampVerifyTimeoutSec(verifyTimeoutSec) + VERIFY_TIMEOUT_APPROVAL_MARGIN_SEC;
}

export function getEditVerifyRpcTimeoutMs(verifyTimeoutSec) {
  const sec = clampVerifyTimeoutSec(verifyTimeoutSec) + VERIFY_TIMEOUT_RPC_MARGIN_SEC;
  return Math.max(MIN_BUILTIN_RPC_TIMEOUT_MS, sec * 1000);
}

export function getBatchStepTimeoutSec(toolName, stepArgs = {}, externalPolicy = null) {
  if (toolName === "run_command") {
    return clampCommandTimeoutSec(stepArgs?.timeout_sec) + CMD_TIMEOUT_MARGIN_SEC;
  }
  if (toolName === "code_diagnostics") {
    return clampDiagnosticsTimeoutSec(stepArgs?.timeout_sec) + CMD_TIMEOUT_MARGIN_SEC;
  }
  if (toolName === "delete_file") {
    return 45;
  }
  if (
    (toolName === "edit_file" || toolName === "edit_files_batch") &&
    typeof stepArgs?.verify === "string" &&
    stepArgs.verify.trim()
  ) {
    return getEditVerifyApprovalTimeoutSec(stepArgs.verify_timeout_sec);
  }
  if (externalPolicy) {
    const n = Number(externalPolicy.timeoutSec);
    const base = Number.isFinite(n) && n > 0 ? n : 90;
    return Math.max(30, Math.min(base, CMD_TIMEOUT_MAX_SEC));
  }
  return 30;
}

export function getBatchStepRpcTimeoutMs(toolName, stepArgs = {}, externalPolicy = null) {
  if (toolName === "run_command") {
    return (clampCommandTimeoutSec(stepArgs?.timeout_sec) + CMD_TIMEOUT_MARGIN_SEC) * 1000;
  }
  if (toolName === "code_diagnostics") {
    return Math.max(MIN_BUILTIN_RPC_TIMEOUT_MS, (clampDiagnosticsTimeoutSec(stepArgs?.timeout_sec) + CMD_TIMEOUT_MARGIN_SEC) * 1000);
  }
  if (
    (toolName === "edit_file" || toolName === "edit_files_batch") &&
    typeof stepArgs?.verify === "string" &&
    stepArgs.verify.trim()
  ) {
    return getEditVerifyRpcTimeoutMs(stepArgs.verify_timeout_sec);
  }
  if (externalPolicy) {
    const n = Number(externalPolicy.timeoutSec);
    const base = Number.isFinite(n) && n > 0 ? n : 90;
    return Math.max(MIN_BUILTIN_RPC_TIMEOUT_MS, Math.min(base * 1000, CMD_TIMEOUT_MAX_SEC * 1000));
  }
  return MIN_BUILTIN_RPC_TIMEOUT_MS;
}

export function computeBatchTimeoutSec(stepBudgetSecs = [], execMode = "sequential") {
  const list = Array.isArray(stepBudgetSecs) ? stepBudgetSecs.map((x) => Math.max(1, Number(x) || 30)) : [];
  if (list.length === 0) return 45;
  const raw =
    execMode === "parallel" && list.length > 1
      ? Math.max(...list) + BATCH_BUDGET_MARGIN_SEC
      : list.reduce((acc, s) => acc + s, 0) + BATCH_BUDGET_MARGIN_SEC;
  return Math.max(45, Math.min(Math.ceil(raw), MAX_BATCH_APPROVAL_TIMEOUT_SEC));
}

export function computeBatchExecutionBudgetMs(stepRpcTimeoutMsList = [], execMode = "sequential") {
  const list = Array.isArray(stepRpcTimeoutMsList)
    ? stepRpcTimeoutMsList.map((x) => Math.max(1000, Number(x) || MIN_BUILTIN_RPC_TIMEOUT_MS))
    : [];
  if (list.length === 0) return MIN_BUILTIN_RPC_TIMEOUT_MS;
  const marginMs = BATCH_BUDGET_MARGIN_SEC * 1000;
  const rawMs =
    execMode === "parallel" && list.length > 1
      ? Math.max(...list) + marginMs
      : list.reduce((acc, ms) => acc + ms, 0) + marginMs;
  return Math.max(MIN_BUILTIN_RPC_TIMEOUT_MS, Math.min(Math.ceil(rawMs), MAX_BATCH_EXECUTION_TIMEOUT_MS));
}
