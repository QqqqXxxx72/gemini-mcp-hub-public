// Bounded ephemeral approval payload store, deterministic payload hashing,
// reviewable display builders, and safe UI projection for RelayHub approvals.

import { isMutatingFileToolCall, normalizeCheckpointAction, requiresMandatoryApproval } from "../shared/operation-policy.mjs";
import { isProjectTaskName } from "../shared/project-task.mjs";
import { normalizeProjectScope } from "./relay-task-grant.mjs";
import { assessCommandRisk } from "../shared/risk.mjs";
import {
  containsSensitiveCredential,
  isSafeSecretReference,
  isSensitiveCredentialKey,
  redactSensitiveText,
  stripUrlQueryForDisplay,
} from "../shared/sensitive.mjs";
import {
  MAX_BATCH_EXECUTION_TIMEOUT_MS,
  MIN_BUILTIN_RPC_TIMEOUT_MS,
  computeBatchExecutionBudgetMs,
  getBatchStepRpcTimeoutMs,
} from "../shared/timeouts.mjs";

export { stripUrlQueryForDisplay };

export const APPROVAL_TTL_MS = 10 * 60 * 1000;
export const APPROVAL_EXECUTION_GRACE_SEC = 60;
export const MAX_EPHEMERAL_APPROVALS = 32;
export const MAX_EPHEMERAL_APPROVAL_BYTES = 2 * 1024 * 1024;
export const MAX_SINGLE_EPHEMERAL_BYTES = 512 * 1024;
export const MAX_REVIEW_COMMAND_CHARS = 16_384;
export const MAX_REVIEW_TOTAL_BYTES = 64 * 1024;
export const MAX_REVIEW_PATH_CHARS = 2_048;
export const MAX_REVIEW_DEPTH = 12;

const UNSAFE_CONTROL_CHAR_RE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F\u202A-\u202E\u2066-\u2069]/;
const READONLY_CHECKPOINT_ACTIONS = new Set(["list", "diff", "show", "get", "status", "inspect"]);
const EGO_SENSITIVE_ARG_KEYS = new Set([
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

const enc = new TextEncoder();

export function utf8ByteLength(str) {
  return enc.encode(String(str ?? "")).byteLength;
}

export function buildApprovalBindingSnapshot(row) {
  return JSON.stringify({
    id: String(row?.id ?? ""),
    kind: String(row?.kind ?? ""),
    args_json: String(row?.args_json ?? ""),
    command: String(row?.command ?? ""),
    cwd: String(row?.cwd ?? ""),
    timeout_sec: Number(row?.timeout_sec),
    risk_level: String(row?.risk_level ?? ""),
    reason: String(row?.reason ?? ""),
    matched_rules: String(row?.matched_rules ?? ""),
    created_at: Number(row?.created_at),
  });
}

export function canonicalJson(value) {
  if (value === null || typeof value === "boolean") return JSON.stringify(value);
  if (typeof value === "number") return Number.isFinite(value) ? JSON.stringify(value) : "null";
  if (typeof value === "string") return JSON.stringify(value);
  if (Array.isArray(value)) {
    return `[${value.map((item) => (item === undefined || typeof item === "function" || typeof item === "symbol" ? "null" : canonicalJson(item))).join(",")}]`;
  }
  if (typeof value === "object") {
    const keys = Object.keys(value).sort();
    const parts = [];
    for (const k of keys) {
      const v = value[k];
      if (v === undefined || typeof v === "function" || typeof v === "symbol") continue;
      parts.push(`${JSON.stringify(k)}:${canonicalJson(v)}`);
    }
    return `{${parts.join(",")}}`;
  }
  return "null";
}

export function cloneJsonValue(value) {
  const raw = JSON.stringify(value);
  return raw === undefined ? null : JSON.parse(raw);
}

export function getApprovalExecutionTimeoutMs(row, getPolicyForStep = null) {
  if (row?.kind === "batch_tools") {
    try {
      const spec = JSON.parse(row.args_json || "{}");
      const raw = Number(spec?.executionTimeoutMs);
      if (Number.isFinite(raw) && raw > 0) {
        return Math.max(MIN_BUILTIN_RPC_TIMEOUT_MS, Math.min(Math.ceil(raw), MAX_BATCH_EXECUTION_TIMEOUT_MS));
      }
      if (Array.isArray(spec?.steps) && spec.steps.length > 0) {
        const execMode = spec.mode === "parallel" ? "parallel" : "sequential";
        return computeBatchExecutionBudgetMs(
          spec.steps.map((s) => {
            const t = String(s?.tool || "");
            return getBatchStepRpcTimeoutMs(t, s?.arguments || {}, getPolicyForStep ? getPolicyForStep(t) : null);
          }),
          execMode
        );
      }
    } catch {}
  }
  return (Math.max(30, Number(row?.timeout_sec || 30)) + APPROVAL_EXECUTION_GRACE_SEC) * 1000;
}

export function sanitizeExternalArgsForDisplay(args, { redactValues = false } = {}) {
  if (!args || typeof args !== "object" || Array.isArray(args)) return {};
  const out = {};
  for (const [k, v] of Object.entries(args)) {
    if (k === "__approvalContext") continue;
    const low = k.toLowerCase();
    if (redactValues && EGO_SENSITIVE_ARG_KEYS.has(low)) {
      const s = v === null || v === undefined ? "" : String(v);
      out[k] = `[REDACTED_VALUE len=${s.length}]`;
    } else if (redactValues && low === "url" && typeof v === "string") {
      out[k] = stripUrlQueryForDisplay(v);
    } else if (typeof v === "string") {
      out[k] = redactSensitiveText(v).slice(0, 300);
    } else if (typeof v === "number" || typeof v === "boolean" || v === null) {
      out[k] = v;
    } else {
      out[k] = redactSensitiveText(JSON.stringify(v)).slice(0, 200);
    }
  }
  return out;
}

export function hasUnsafeControlChars(str) {
  return UNSAFE_CONTROL_CHAR_RE.test(String(str ?? ""));
}

export function assertReviewableText(rawText, label, maxChars = MAX_REVIEW_COMMAND_CHARS) {
  const text = String(rawText ?? "");
  if (text.length > maxChars) {
    return `${label} 超过完整可审上限 (${maxChars} 字符，实际 ${text.length} 字符)，已拒绝创建审批。请拆分操作或改用脚本文件/秘密引用，禁止执行被截断内容。`;
  }
  if (hasUnsafeControlChars(text)) {
    return `${label} 包含不可安全展示的控制字符或双向覆盖字符，已拒绝创建审批。请移除隐藏字符后重试。`;
  }
  if (containsSensitiveCredential(text)) {
    return `${label} 包含明文敏感凭据，无法在审批界面完整且安全地展示（禁止执行被脱敏替换的内容）。请改用环境变量或安全秘密引用（如 $VAR、\${VAR}、%VAR%、$env:VAR）。`;
  }
  return "";
}

function validateNonEgoValueForReview(val, pathLabel, depth = 0) {
  if (depth > MAX_REVIEW_DEPTH) {
    return `${pathLabel} 参数嵌套过深，无法完整且安全地展示，已拒绝创建审批。`;
  }
  if (val === null || val === undefined || typeof val === "boolean") return "";
  if (typeof val === "number") {
    return Number.isFinite(val) ? "" : `${pathLabel} 包含非法数值，无法安全审批。`;
  }
  if (typeof val === "string") {
    return assertReviewableText(val, pathLabel, MAX_REVIEW_COMMAND_CHARS);
  }
  if (Array.isArray(val)) {
    for (let i = 0; i < val.length; i++) {
      const err = validateNonEgoValueForReview(val[i], `${pathLabel}[${i}]`, depth + 1);
      if (err) return err;
    }
    return "";
  }
  if (typeof val === "object") {
    for (const [k, v] of Object.entries(val)) {
      if (k === "__approvalContext") {
        return `检测到禁止的保留参数 '__approvalContext' (${pathLabel})。`;
      }
      const keyErr = assertReviewableText(k, `${pathLabel} 参数名`, 256);
      if (keyErr) return keyErr;
      if (isSensitiveCredentialKey(k) && typeof v === "string" && !isSafeSecretReference(v)) {
        return `${pathLabel}.${k} 为敏感凭据字段，无法在审批界面完整且安全地展示（禁止执行被脱敏或隐藏的凭据参数）。请改用环境变量或安全秘密引用。`;
      }
      const valErr = validateNonEgoValueForReview(v, `${pathLabel}.${k}`, depth + 1);
      if (valErr) return valErr;
    }
    return "";
  }
  return `${pathLabel} 包含不可序列化参数类型 (${typeof val})。`;
}

export function buildExternalApprovalDisplay(rawArgs, { isEgo = false, redactValues = false, label = "外部工具参数" } = {}) {
  const src = rawArgs && typeof rawArgs === "object" && !Array.isArray(rawArgs) ? rawArgs : {};
  const cleanArgs = {};
  for (const [k, v] of Object.entries(src)) {
    if (k === "__approvalContext") continue;
    cleanArgs[k] = v;
  }
  if (isEgo || redactValues) {
    const displayArgs = sanitizeExternalArgsForDisplay(cleanArgs, { redactValues: true });
    const bytes = utf8ByteLength(JSON.stringify(displayArgs));
    if (bytes > MAX_REVIEW_TOTAL_BYTES) {
      return {
        error: `${label} 展示摘要超过上限 (${MAX_REVIEW_TOTAL_BYTES} 字节)，已拒绝创建审批。请拆分操作后重试。`,
      };
    }
    return { displayArgs, displayComplete: true, redactedDisplay: true, displayBytes: bytes };
  }
  const err = validateNonEgoValueForReview(cleanArgs, label);
  if (err) return { error: err };
  const cloned = cloneJsonValue(cleanArgs) || {};
  const bytes = utf8ByteLength(JSON.stringify(cloned));
  if (bytes > MAX_REVIEW_TOTAL_BYTES) {
    return {
      error: `${label} 超过完整可审上限 (${MAX_REVIEW_TOTAL_BYTES} 字节，实际 ${bytes} 字节)，已拒绝创建审批。请拆分操作或改用秘密引用，禁止执行未完整展示的参数。`,
    };
  }
  return { displayArgs: cloned, displayComplete: true, redactedDisplay: false, displayBytes: bytes };
}

function summarizeBodyOmission(label, text) {
  const s = String(text ?? "");
  const bytes = utf8ByteLength(s);
  const lines = s ? s.split(/\r?\n/).length : 0;
  const hasSecret = containsSensitiveCredential(s);
  return `${label} ${bytes} 字节 (${lines} 行)${hasSecret ? "，检测到明文凭据模式" : ""}，仅展示元数据入库，原始执行载荷仅保存在短期内存待审批`;
}

export function buildEditVerifyDisplay({ name, args, verifyCmd, verifyCwd }) {
  const cmdErr = assertReviewableText(verifyCmd, `${name} verify 命令`, MAX_REVIEW_COMMAND_CHARS);
  if (cmdErr) return { error: cmdErr };
  if (verifyCwd) {
    const cwdErr = assertReviewableText(verifyCwd, `${name} verify_cwd`, MAX_REVIEW_PATH_CHARS);
    if (cwdErr) return { error: cwdErr };
  }
  const files = [];
  const notes = [];
  if (name === "edit_files_batch" && Array.isArray(args?.files)) {
    for (let i = 0; i < args.files.length; i++) {
      const f = args.files[i] || {};
      const fp = String(f.path || "");
      const fpErr = assertReviewableText(fp, `edit_files_batch files[${i}].path`, MAX_REVIEW_PATH_CHARS);
      if (fpErr) return { error: fpErr };
      files.push(fp);
      const t = f.target !== undefined ? String(f.target) : "";
      const r = f.replacement !== undefined ? String(f.replacement) : "";
      notes.push(`${fp || `#${i + 1}`}: ${summarizeBodyOmission("target", t)}；${summarizeBodyOmission("replacement", r)}`);
    }
  } else {
    const fp = String(args?.path || "");
    const fpErr = assertReviewableText(fp, `${name} path`, MAX_REVIEW_PATH_CHARS);
    if (fpErr) return { error: fpErr };
    if (fp) files.push(fp);
    if (args?.target !== undefined || args?.replacement !== undefined) {
      notes.push(
        `${summarizeBodyOmission("target", args?.target ?? "")}；${summarizeBodyOmission("replacement", args?.replacement ?? "")}`
      );
    }
  }
  const summary = {
    toolName: name,
    verifyCmd,
    verifyCwd: verifyCwd || "",
    files,
    isWrite: true,
    contentOmitted: notes.length > 0,
    contentNote: notes.length > 0 ? notes.join("\n") : "",
  };
  if (utf8ByteLength(JSON.stringify(summary)) > MAX_REVIEW_TOTAL_BYTES) {
    return {
      error: `${name} 审批展示信息超过上限 (${MAX_REVIEW_TOTAL_BYTES} 字节)，已拒绝创建审批。请拆分为更小的编辑操作。`,
    };
  }
  return { summary };
}

export function buildBatchDisplaySteps({
  normalizedSteps,
  extPolicies,
  extModes,
  builtinNames,
  getEffectiveExternalPolicy,
}) {
  const displaySteps = [];
  const stepPolicySnapshots = [];

  for (let i = 0; i < normalizedSteps.length; i++) {
    const st = normalizedSteps[i];
    const tool = String(st.tool || "");
    const args = st.arguments && typeof st.arguments === "object" && !Array.isArray(st.arguments) ? st.arguments : {};
    const stepBase = {
      index: i + 1,
      tool,
      id: st.id || "",
      riskLevel: "safe",
      isWrite: false,
      writeMode: "read",
      writeLabel: "只读",
      target: "",
      cwd: "",
      command: "",
      argsPreview: "",
      bodyOmitted: false,
      bodyNote: "",
      matchedRules: [],
    };

    if (tool === "run_command") {
      const cmdStr = String(args.command || "");
      const cwdStr = String(args.cwd || "");
      const cmdErr = assertReviewableText(cmdStr, `batch_tools 步骤 ${i + 1} (run_command) 命令`, MAX_REVIEW_COMMAND_CHARS);
      if (cmdErr) return { error: cmdErr };
      if (cwdStr) {
        const cwdErr = assertReviewableText(cwdStr, `batch_tools 步骤 ${i + 1} (run_command) cwd`, MAX_REVIEW_PATH_CHARS);
        if (cwdErr) return { error: cwdErr };
      }
      const { riskLevel, matchedRules } = assessCommandRisk(cmdStr, args.risk_level || "safe");
      const strictSafe = riskLevel === "safe" && !(matchedRules || []).length;
      displaySteps.push({
        ...stepBase,
        riskLevel,
        isWrite: !strictSafe,
        writeMode: strictSafe ? "read" : "may_write",
        writeLabel: strictSafe ? "只读命令" : "可能写入/执行命令",
        cwd: cwdStr,
        command: cmdStr,
        matchedRules: matchedRules || [],
      });
      continue;
    }

    if (tool === "delete_file") {
      const rawPath = String(args.path || "");
      const pathErr = assertReviewableText(rawPath, `batch_tools 步骤 ${i + 1} (delete_file) 路径`, MAX_REVIEW_PATH_CHARS);
      if (pathErr) return { error: pathErr };
      displaySteps.push({
        ...stepBase,
        riskLevel: "high",
        isWrite: true,
        writeMode: "write",
        writeLabel: "删除（写入）",
        target: rawPath,
        matchedRules: ["destructive_delete"],
      });
      continue;
    }

    if (tool === "write_file" || tool === "edit_file" || tool === "edit_files_batch") {
      const targets = [];
      const bodyNotes = [];
      if (tool === "edit_files_batch" && Array.isArray(args.files)) {
        for (let j = 0; j < args.files.length; j++) {
          const f = args.files[j] || {};
          const fp = String(f.path || "");
          const fpErr = assertReviewableText(fp, `batch_tools 步骤 ${i + 1} files[${j}].path`, MAX_REVIEW_PATH_CHARS);
          if (fpErr) return { error: fpErr };
          targets.push(fp);
          bodyNotes.push(`${fp || `#${j + 1}`}: ${summarizeBodyOmission("target", f.target ?? "")}；${summarizeBodyOmission("replacement", f.replacement ?? "")}`);
        }
      } else {
        const fp = String(args.path || "");
        const fpErr = assertReviewableText(fp, `batch_tools 步骤 ${i + 1} (${tool}) 路径`, MAX_REVIEW_PATH_CHARS);
        if (fpErr) return { error: fpErr };
        if (fp) targets.push(fp);
        if (tool === "write_file") {
          bodyNotes.push(summarizeBodyOmission("写入内容", args.content ?? ""));
        } else {
          bodyNotes.push(`${summarizeBodyOmission("target", args.target ?? "")}；${summarizeBodyOmission("replacement", args.replacement ?? "")}`);
        }
      }

      let verifyCmd = "";
      let verifyCwd = "";
      let riskLevel = "moderate";
      let matchedRules = ["file_write"];
      if ((tool === "edit_file" || tool === "edit_files_batch") && typeof args.verify === "string" && args.verify.trim()) {
        verifyCmd = args.verify.trim();
        verifyCwd = String(args.verify_cwd || "");
        const vErr = assertReviewableText(verifyCmd, `batch_tools 步骤 ${i + 1} (${tool}) verify 命令`, MAX_REVIEW_COMMAND_CHARS);
        if (vErr) return { error: vErr };
        if (verifyCwd) {
          const cwdErr = assertReviewableText(verifyCwd, `batch_tools 步骤 ${i + 1} (${tool}) verify_cwd`, MAX_REVIEW_PATH_CHARS);
          if (cwdErr) return { error: cwdErr };
        }
        const vr = assessCommandRisk(verifyCmd, "safe");
        riskLevel = vr.riskLevel;
        matchedRules = [...new Set(["file_write", ...(vr.matchedRules || [])])];
      }
      displaySteps.push({
        ...stepBase,
        riskLevel,
        isWrite: true,
        writeMode: "write",
        writeLabel: "写入",
        target: targets.join(", "),
        cwd: verifyCwd,
        command: verifyCmd,
        bodyOmitted: bodyNotes.length > 0,
        bodyNote: bodyNotes.join("\n"),
        matchedRules,
      });
      continue;
    }

    if (tool === "checkpoints") {
      const action = normalizeCheckpointAction(args);
      const mutating = isMutatingFileToolCall(tool, args);
      const isRead = READONLY_CHECKPOINT_ACTIONS.has(action);
      const ids = Array.isArray(args.checkpoint_ids)
        ? args.checkpoint_ids.map((x) => String(x || ""))
        : (args.checkpoint_id ? [String(args.checkpoint_id)] : []);
      const target = ids.join(", ") || String(args.batch_id || "");
      const targetErr = assertReviewableText(
        `${action} ${target}`,
        `batch_tools 步骤 ${i + 1} (checkpoints) 参数`,
        MAX_REVIEW_PATH_CHARS
      );
      if (targetErr) return { error: targetErr };
      displaySteps.push({
        ...stepBase,
        riskLevel: mutating ? "high" : (isRead ? "safe" : "moderate"),
        isWrite: mutating,
        writeMode: mutating ? "write" : (isRead ? "read" : "unknown"),
        writeLabel: mutating ? `恢复快照（写入: ${action}）` : (isRead ? `只读（${action || "list"}）` : `未知动作（禁止写入: ${action || "empty"}）`),
        target,
        argsPreview: JSON.stringify({ action: action || "", ...(args.batch_id ? { batch_id: String(args.batch_id) } : {}), ...(ids.length ? { checkpoint_ids: ids } : {}) }),
        matchedRules: mutating ? ["checkpoint_restore"] : (isRead ? [] : ["unknown_checkpoint_action"]),
      });
      continue;
    }

    if (tool === "hub_call" || !builtinNames.has(tool)) {
      const isHubCall = tool === "hub_call";
      const targetTool = isHubCall ? String(args.tool || "").trim() : tool;
      const targetArgs = isHubCall
        ? (args.arguments && typeof args.arguments === "object" && !Array.isArray(args.arguments) ? args.arguments : {})
        : args;
      const policy = getEffectiveExternalPolicy(targetTool, extPolicies, extModes);
      if (!policy) {
        return { error: `batch_tools 步骤 ${i + 1} 引用未知外部工具 '${targetTool}'。` };
      }
      const extDisplay = buildExternalApprovalDisplay(targetArgs, {
        isEgo: policy.engine === "ego",
        redactValues: Boolean(policy.redactArgs),
        label: `batch_tools 步骤 ${i + 1} (${isHubCall ? `hub_call->${targetTool}` : targetTool})`,
      });
      if (extDisplay.error) return { error: extDisplay.error };
      stepPolicySnapshots.push({
        stepIndex: i,
        toolName: targetTool,
        viaHubCall: isHubCall,
        serverId: policy.serverId || "hub",
        engine: policy.engine || "external",
        originalName: policy.originalName || "",
        mandatoryApproval: requiresMandatoryApproval(policy),
      });
      displaySteps.push({
        ...stepBase,
        riskLevel: policy.mandatoryApproval ? "high" : (policy.requireApproval ? "moderate" : "safe"),
        isWrite: false,
        writeMode: "unknown",
        writeLabel: "外部工具（未知副作用）",
        target: isHubCall ? `hub_call -> ${targetTool} [${policy.serverId || "hub"}]` : `${targetTool} [${policy.serverId || "hub"}]`,
        argsPreview: JSON.stringify(extDisplay.displayArgs),
        matchedRules: [`external:${policy.serverId || "hub"}`],
      });
      continue;
    }

    // Other built-in tools (read/search/diagnostics/system info)
    const extDisplay = buildExternalApprovalDisplay(args, {
      isEgo: false,
      redactValues: false,
      label: `batch_tools 步骤 ${i + 1} (${tool})`,
    });
    if (extDisplay.error) return { error: extDisplay.error };
    const isDiag = tool === "code_diagnostics";
    const target = String(args.path || args.file || args.query || args.url || "");
    const cwd = String(args.cwd || "");
    displaySteps.push({
      ...stepBase,
      riskLevel: isDiag ? "moderate" : "safe",
      isWrite: isDiag,
      writeMode: isDiag ? "may_write" : "read",
      writeLabel: isDiag ? "诊断（可写工作区可能运行检查器）" : "只读",
      target,
      cwd,
      argsPreview: Object.keys(extDisplay.displayArgs).length ? JSON.stringify(extDisplay.displayArgs) : "",
    });
  }

  const totalBytes = utf8ByteLength(JSON.stringify(displaySteps));
  if (totalBytes > MAX_REVIEW_TOTAL_BYTES) {
    return {
      error: `批量审批详情超过完整可审上限 (${MAX_REVIEW_TOTAL_BYTES} 字节，实际 ${totalBytes} 字节)，已拒绝创建审批。请拆分为更小的批处理，禁止未标记截断展示。`,
    };
  }
  return { displaySteps, stepPolicySnapshots, totalBytes };
}

export function buildBatchPreviewCommand(displaySteps) {
  const parts = displaySteps.map((s) => {
    const t = s.command ? s.command.replace(/\s+/g, " ") : (s.target || "");
    return `[${s.index}] ${s.tool} (${s.riskLevel}, ${s.writeLabel})${t ? `: ${t}` : ""}`;
  });
  return `batch_tools (${displaySteps.length} steps): ${parts.join(" | ")}`;
}

export class EphemeralApprovalStore {
  constructor({
    maxCount = MAX_EPHEMERAL_APPROVALS,
    maxBytes = MAX_EPHEMERAL_APPROVAL_BYTES,
    maxSingleBytes = MAX_SINGLE_EPHEMERAL_BYTES,
    defaultTtlMs = APPROVAL_TTL_MS,
    nowFn = null,
    onDelete = null,
    onClear = null,
  } = {}) {
    this.maxCount = maxCount;
    this.maxBytes = maxBytes;
    this.maxSingleBytes = maxSingleBytes;
    this.defaultTtlMs = defaultTtlMs;
    this._now = typeof nowFn === "function" ? nowFn : () => Date.now();
    this._onDelete = typeof onDelete === "function" ? onDelete : null;
    this._onClear = typeof onClear === "function" ? onClear : null;
    this._map = new Map();
    this._totalBytes = 0;
    this._expiryTimer = null;
    this._expiryAt = 0;
    this._lastTimerNow = null;
  }

  _dropEntry(key, rec) {
    this._totalBytes = Math.max(0, this._totalBytes - Number(rec?.byteSize || 0));
    this._map.delete(key);
    if (this._onDelete) {
      try {
        this._onDelete(key);
      } catch {}
    }
  }

  _clearExpiryTimer() {
    if (this._expiryTimer !== null) {
      clearTimeout(this._expiryTimer);
      this._expiryTimer = null;
      this._expiryAt = 0;
    }
  }

  _syncExpiryTimer(now = this._now(), fromTimer = false) {
    if (this._map.size === 0) {
      this._clearExpiryTimer();
      this._lastTimerNow = null;
      return;
    }
    let earliest = Infinity;
    for (const rec of this._map.values()) {
      const exp = Number(rec?.expiresAt || 0);
      if (exp < earliest) earliest = exp;
    }
    if (!Number.isFinite(earliest)) {
      this._clearExpiryTimer();
      return;
    }
    // Keep the existing timer intact when the earliest deadline has not changed (never renew).
    if (this._expiryTimer !== null && this._expiryAt === earliest) return;
    this._clearExpiryTimer();
    // Prevent livelock when a frozen fake clock invokes the callback repeatedly at the same timestamp.
    if (fromTimer && this._lastTimerNow === now) return;
    this._lastTimerNow = fromTimer ? now : null;
    const timer = setTimeout(() => {
      if (this._expiryTimer === timer) {
        this._expiryTimer = null;
        this._expiryAt = 0;
      }
      const fireNow = this._now();
      this.prune(fireNow, true);
      if (this._map.size > 0 && this._expiryTimer === null) this._syncExpiryTimer(fireNow, true);
    }, Math.max(1, earliest - now + 1));
    timer.unref?.();
    this._expiryTimer = timer;
    this._expiryAt = earliest;
  }

  prune(now = this._now(), fromTimer = false) {
    let removed = false;
    for (const [k, rec] of this._map.entries()) {
      if (!rec || now > Number(rec.expiresAt || 0)) {
        this._dropEntry(k, rec);
        removed = true;
      }
    }
    if (removed) this._syncExpiryTimer(now, fromTimer);
  }

  canFit(byteSize, now = this._now()) {
    this.prune(now);
    if (byteSize > this.maxSingleBytes) {
      return {
        ok: false,
        error: `单条待审批载荷超过内存上限 (${this.maxSingleBytes} 字节，实际 ${byteSize} 字节)，已拒绝创建审批。请拆分操作后重试。`,
      };
    }
    if (this._map.size >= this.maxCount) {
      return {
        ok: false,
        error: `待审批内存队列已满 (${this.maxCount} 条上限)，请先审批/拒绝现有请求或等待过期。`,
      };
    }
    if (this._totalBytes + byteSize > this.maxBytes) {
      return {
        ok: false,
        error: `待审批内存占用已达上限 (${this.maxBytes} 字节)，请先处理现有请求或等待过期。`,
      };
    }
    return { ok: true };
  }

  put(approvalId, { kind, connId = "", payloadJson, reviewSnapshotJson, expiresAt, byteSize }, now = this._now()) {
    const key = String(approvalId);
    const pJson = String(payloadJson ?? "");
    const rJson = String(reviewSnapshotJson ?? "");
    const size = Number.isFinite(byteSize) ? byteSize : utf8ByteLength(pJson) + utf8ByteLength(rJson);
    const prev = this._map.get(key);
    if (prev) this._dropEntry(key, prev);
    const fit = this.canFit(size, now);
    if (!fit.ok) {
      this._syncExpiryTimer(now);
      return fit;
    }
    this._map.set(key, {
      kind,
      connId: String(connId || ""),
      payloadJson: pJson,
      reviewSnapshotJson: rJson,
      expiresAt: Number(expiresAt) || now + this.defaultTtlMs,
      byteSize: size,
    });
    this._totalBytes += size;
    this._syncExpiryTimer(now);
    return { ok: true, byteSize: size };
  }

  peek(approvalId, now = this._now()) {
    this.prune(now);
    const key = String(approvalId);
    const rec = this._map.get(key);
    if (!rec || now > Number(rec.expiresAt || 0)) {
      if (rec) this.delete(key, now);
      return null;
    }
    return rec;
  }

  delete(approvalId, now = this._now()) {
    const key = String(approvalId);
    const rec = this._map.get(key);
    if (!rec) return false;
    this._dropEntry(key, rec);
    if (this._map.size === 0) {
      this._clearExpiryTimer();
      this._lastTimerNow = null;
    } else if (Number(rec.expiresAt || 0) === this._expiryAt) {
      this._syncExpiryTimer(now);
    }
    return true;
  }

  deleteByConnId(connId, now = this._now()) {
    const target = String(connId || "");
    if (!target) return 0;
    let removed = 0;
    for (const [k, rec] of this._map.entries()) {
      if (rec?.connId === target) {
        this._dropEntry(k, rec);
        removed += 1;
      }
    }
    if (removed > 0) {
      if (this._map.size === 0) {
        this._clearExpiryTimer();
        this._lastTimerNow = null;
      } else {
        this._syncExpiryTimer(now);
      }
    }
    return removed;
  }

  getEarliestExpiry() {
    let earliest = Infinity;
    for (const rec of this._map.values()) {
      const exp = Number(rec?.expiresAt || 0);
      if (Number.isFinite(exp) && exp < earliest) earliest = exp;
    }
    return earliest;
  }

  clear() {
    this._map.clear();
    this._totalBytes = 0;
    this._clearExpiryTimer();
    this._lastTimerNow = null;
    if (this._onClear) {
      try {
        this._onClear();
      } catch {}
    }
  }

  getStats() {
    return {
      count: this._map.size,
      totalBytes: this._totalBytes,
      maxCount: this.maxCount,
      maxBytes: this.maxBytes,
    };
  }
}

export function formatApprovalForUi(row) {
  if (!row) return null;
  let parsed = null;
  if (typeof row.args_json === "string" && row.args_json.trim()) {
    try {
      parsed = JSON.parse(row.args_json);
    } catch {
      parsed = null;
    }
  }
  const isV2 = Boolean(parsed && typeof parsed === "object" && parsed.v === 2);
  const isEgoLegacy = Boolean(parsed && parsed.ephemeralArgs === true && parsed.redactArgs === true);
  const expiresAt = parsed && Number.isFinite(Number(parsed.expiresAt)) ? Number(parsed.expiresAt) : null;
  const mandatoryApproval = Boolean(
    parsed && (parsed.mandatoryApproval === true || parsed.engine === "ego" || parsed.engine === "project_test")
  );

  const out = {
    id: row.id,
    kind: row.kind,
    command: row.command,
    cwd: row.cwd || "",
    timeout_sec: row.timeout_sec,
    risk_level: row.risk_level,
    reason: row.reason || "",
    matched_rules: row.matched_rules || "[]",
    status: row.status,
    created_at: row.created_at,
    started_at: row.started_at ?? null,
    resolved_at: row.resolved_at ?? null,
    expires_at: expiresAt,
    mandatory_approval: mandatoryApproval,
    display_complete: isV2 ? parsed.displayComplete === true : isEgoLegacy,
    is_legacy: !isV2 && !isEgoLegacy,
  };

  if (mandatoryApproval) {
    const isProjectTask = parsed?.engine === "project_test" && isProjectTaskName(String(parsed.originalName || ""));
    out.policy_note =
      parsed?.engine === "ego"
        ? "ego-browser 强制人工审批（不可被 Bypass/Allow 降级；敏感表单值与 URL 查询参数已脱敏，原始执行载荷仅保存在短期内存）"
        : isProjectTask
          ? "受限项目任务强制审批（将修改所列源码文件并在隔离测试通过后事务写入；不可被 Bypass/Allow 降级；原始补丁仅保存在短期内存，未取到完整计划前禁止批准）"
          : parsed?.engine === "project_test"
            ? "受限沙箱测试强制审批（非只读查询；修改所列实现文件后授权内仍可重跑；结果仅供参考，不可作提权或发布凭据）"
            : "网关强制人工审批（不可被 Bypass/Allow 降级；本地端强制边界取决于客户端版本，非仅靠 Worker 保证）";
  }

  if (out.is_legacy) {
    out.legacy_notice = "旧版或不可还原的待批记录，不含完整绑定元数据；后端将拒绝执行，请拒绝并重新发起。";
    return out;
  }

  if (row.kind === "batch_tools" && isV2 && Array.isArray(parsed.displaySteps)) {
    out.display_steps = parsed.displaySteps;
    out.batch_meta = {
      mode: parsed.mode === "parallel" ? "parallel" : "sequential",
      stopOnError: parsed.stopOnError !== false,
      stepCount: Number(parsed.stepCount || parsed.displaySteps.length),
    };
  } else if (row.kind === "edit_verify" && isV2 && parsed.editSummary) {
    out.edit_summary = parsed.editSummary;
  } else if (row.kind === "command" && isV2) {
    out.command_summary = {
      commandLen: Number(parsed.commandLen ?? String(row.command || "").length),
      cwd: String(row.cwd || ""),
      displayComplete: parsed.displayComplete === true,
    };
  } else if (row.kind === "delete_file" && isV2) {
    out.delete_summary = {
      path: String(parsed.path || ""),
      displayComplete: parsed.displayComplete === true,
    };
  } else if (row.kind === "external_tool" && (isV2 || isEgoLegacy)) {
    const tgTag =
      row.status === "pending" && typeof parsed.taskGrantTag === "string" && /^[A-Za-z0-9_-]{12}$/.test(parsed.taskGrantTag)
        ? parsed.taskGrantTag
        : "";
    const ptScope = parsed.engine === "project_test" ? normalizeProjectScope(parsed.projectScope) : "";
    const isProjectTask = parsed.engine === "project_test" && isProjectTaskName(String(parsed.originalName || ""));
    const ptSummary =
      isProjectTask && parsed.projectTaskSummary && typeof parsed.projectTaskSummary === "object"
        ? parsed.projectTaskSummary
        : null;
    out.external_summary = {
      name: String(parsed.name || ""),
      originalName: String(parsed.originalName || ""),
      serverId: String(parsed.serverId || "hub"),
      engine: String(parsed.engine || "external"),
      mandatoryApproval,
      redactArgs: Boolean(parsed.redactArgs) || isProjectTask,
      taskId: String(parsed.taskId || ""),
      args: isProjectTask ? {} : (parsed.args && typeof parsed.args === "object" ? parsed.args : {}),
      ...(ptScope ? { projectScope: ptScope } : {}),
      ...(ptSummary ? { projectTaskSummary: ptSummary } : {}),
      ...(tgTag ? { taskGrantTag: tgTag } : {}),
    };
  }

  return out;
}
