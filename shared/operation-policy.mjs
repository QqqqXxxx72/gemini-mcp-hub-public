// Shared pure-ESM operation classification & mandatory-approval policy.
// Imported by both the Cloudflare Worker gateway and the local Node client.

export const DEFAULT_GATEWAY_MODE = "readonly";

export const MUTATING_FILE_TOOLS = new Set([
  "write_file",
  "edit_file",
  "edit_files_batch",
  "delete_file",
]);

export const MUTATING_CHECKPOINT_ACTIONS = new Set([
  "restore",
  "restore_batch",
]);

export const UNSAFE_BROWSER_CODE = "browser_run_code_unsafe";

export function isUnsafeBrowserCode(name) {
  return String(name ?? "").trim().toLowerCase() === UNSAFE_BROWSER_CODE;
}

// The gateway carries a reason for review. Only inline code reaches Playwright.
export function validBrowserCode(args, allowReason = false) {
  return Boolean(args && Object.hasOwn(args, "code") && typeof args.code === "string" && args.code.trim() &&
    Object.keys(args).every(k => k === "code" || (allowReason && k === "reason" && typeof args.reason === "string")));
}

export const MANDATORY_APPROVAL_ORIGINAL_TOOLS = new Set([
  "browser_evaluate",
  UNSAFE_BROWSER_CODE,
]);

/**
 * Normalize the `action` field of a `checkpoints` tool call.
 * Used by both classification and execution branches so they always agree.
 */
export function normalizeCheckpointAction(args) {
  if (!args || typeof args !== "object" || Array.isArray(args)) return "";
  return String(args.action ?? "").trim().toLowerCase();
}

/**
 * Return true iff the given built-in tool call mutates workspace files.
 * Unknown checkpoint actions return false and must never fall through to writes.
 */
export function isMutatingFileToolCall(name, args) {
  const toolName = String(name ?? "").trim();
  if (MUTATING_FILE_TOOLS.has(toolName)) {
    return true;
  }
  if (toolName === "checkpoints") {
    const action = normalizeCheckpointAction(args);
    return MUTATING_CHECKPOINT_ACTIONS.has(action);
  }
  return false;
}

/**
 * Return true iff an external MCP tool policy requires non-downgradeable human approval.
 * Accepts `{ engine, originalName, approvalPolicy, mandatoryApproval }`.
 */
export function requiresMandatoryApproval(policy) {
  if (!policy || typeof policy !== "object") return false;
  if (policy.mandatoryApproval === true) return true;
  const engine = String(policy.engine ?? "").trim().toLowerCase();
  if (engine === "ego" || engine === "project_test") return true;
  const approvalPolicy = String(policy.approvalPolicy ?? "").trim().toLowerCase();
  if (approvalPolicy === "always") return true;
  const originalName = String(policy.originalName ?? "").trim().toLowerCase();
  if (MANDATORY_APPROVAL_ORIGINAL_TOOLS.has(originalName)) return true;
  return false;
}
