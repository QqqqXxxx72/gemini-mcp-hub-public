// Stateless approval/task-grant helpers, card renderers, and per-mount approvals controller for Web Console.
import {
  isPlainObject,
  isValidTaskGrantTag,
  normalizeProjectScope,
  normalizeTaskGrant,
  reconcileKeyedList,
  recordRevokedTaskGrantId,
  shouldApplyTaskGrant,
} from "./console-state.js";

const PROJECT_TASK_NAME_RE = /^task_[0-9a-f]{24}$/;
const PROJECT_TASK_SHA_RE = /^(?:[0-9a-f]{16}|[0-9a-f]{64})$/;
const PROJECT_TASK_MAX_BYTES = 16 * 1024;
const PROJECT_TASK_MAX_FILES = 4;
const PROJECT_TASK_PLAN_KEYS = new Set(["path", "expected_sha256", "target", "replacement"]);
const UTF8_ENCODER = typeof TextEncoder !== "undefined" ? new TextEncoder() : null;

export const TASK_GRANT_COPY = Object.freeze({
  project_task: Object.freeze({
    title: "可选 · 受限项目任务复用授权（默认关闭）",
    detail1Suffix: " · 首次批准后，5 分钟内最多再免批执行 3 次（共 1+3 次，不续期，受独占会话到期与本机单调时钟双限）。",
    detail2: "范围: 仅限当前独占会话与上述全部可编辑文件清单（entry 禁改）；后续可变更这些文件内的补丁和基准哈希，但每次仍严格校验；测试/CAS/超时/权限错误会立即撤销。",
    optInLabel: "我已确认允许 5 分钟内再免批最多 3 次，且仅限上述可编辑文件内变更补丁与基准哈希（入口禁改，非只读）",
    barNote: "受限项目任务授权（非只读，允许编辑）：仅限当前独占会话内修改已授权可编辑文件并运行固定入口（entry 禁改，每次仍严格校验补丁与基准哈希）；基础设施/CAS/超时/权限错误会立即撤销。",
  }),
  project_test: Object.freeze({
    title: "可选 · 受限测试临时授权（默认关闭）",
    detail1Suffix: " · 首次批准后，5 分钟内最多再免批重跑 3 次（共 1+3 次，过期自动失效且绝不延长）。",
    detail2: "范围: 仅限同一固定测试入口与上述可变实现文件（直调或解析到同一目标的 hub_call）；修改上述已列出实现文件后仍可重跑，测试断言失败可继续复验，基础设施错误/超时/取消会立即撤销。",
    optInLabel: "我已确认上述入口与可变文件清单，知悉非只读且允许 5 分钟内再重跑最多 3 次（结果仅供参考）",
    barNote: "受限测试临时授权（非只读）：仅限当前独占会话重跑固定测试与已声明可变文件；基础设施错误/超时/取消会立即撤销。",
  }),
  readonly_ext: Object.freeze({
    title: "可选 · 任务级临时授权（默认关闭）",
    detail1Suffix: " · 首次批准后，5 分钟内最多再免批执行 3 次（共 1+3 次，过期自动失效且绝不延长）。",
    detail2: "范围: 仅限完全相同的工具与完全相同参数（直调或解析到同一目标的 hub_call）；宿主必须为每个任务单独建立独占会话并在结束时销毁，普通共用令牌对话不适用。",
    optInLabel: "我已确认上述标记与范围，允许 5 分钟内再执行最多 3 次完全相同查询",
    barNote: "仅限当前独占任务会话内完全相同的低风险只读外部查询；不会展示密钥、凭据或授权编号。",
  }),
});

function getTaskGrantCopy(isProjectTask, isProjectTest) {
  if (isProjectTask) return TASK_GRANT_COPY.project_task;
  if (isProjectTest) return TASK_GRANT_COPY.project_test;
  return TASK_GRANT_COPY.readonly_ext;
}

export function isApprovalReviewable(a) {
  return Boolean(a && !a.is_legacy && a.display_complete !== false);
}

function isValidUnicodeNoNul(str) {
  if (typeof str !== "string") return false;
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    if (code === 0) return false;
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = str.charCodeAt(i + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) return false;
      i++;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return false;
    }
  }
  return true;
}

function utf8ByteLength(str) {
  if (UTF8_ENCODER) return UTF8_ENCODER.encode(str).length;
  let bytes = 0;
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    if (code < 0x80) bytes += 1;
    else if (code < 0x800) bytes += 2;
    else if (code >= 0xd800 && code <= 0xdbff) { bytes += 4; i++; }
    else bytes += 3;
  }
  return bytes;
}

export function isProjectTaskName(name) {
  return typeof name === "string" && PROJECT_TASK_NAME_RE.test(name);
}

export function isProjectTaskApproval(a) {
  if (!a || a.kind !== "external_tool") return false;
  const ext = a.external_summary;
  return Boolean(
    ext &&
    typeof ext === "object" &&
    !Array.isArray(ext) &&
    ext.engine === "project_test" &&
    isProjectTaskName(ext.originalName)
  );
}

export function normalizeProjectTaskPlan(raw, projectScope) {
  const scopeStr = normalizeProjectScope(projectScope);
  if (!scopeStr) return null;
  const scopeLines = scopeStr.split("\n");
  const entryPath = scopeLines[0];
  const editableSet = new Set(scopeLines.slice(1));
  if (!editableSet.size) return null;
  if (!isPlainObject(raw)) return null;
  const topKeys = Object.keys(raw);
  if (topKeys.length !== 1 || topKeys[0] !== "files") return null;
  if (!Array.isArray(raw.files) || raw.files.length < 1 || raw.files.length > PROJECT_TASK_MAX_FILES) return null;

  const seenPaths = new Set();
  const files = [];
  for (let i = 0; i < raw.files.length; i++) {
    const item = raw.files[i];
    if (!isPlainObject(item)) return null;
    const keys = Object.keys(item);
    if (keys.length !== PROJECT_TASK_PLAN_KEYS.size || keys.some((k) => !PROJECT_TASK_PLAN_KEYS.has(k))) return null;
    const { path: p, expected_sha256: sha, target, replacement } = item;
    if (typeof p !== "string" || !p || p === entryPath || !editableSet.has(p) || seenPaths.has(p)) return null;
    if (typeof sha !== "string" || !PROJECT_TASK_SHA_RE.test(sha)) return null;
    if (typeof target !== "string" || !target.length || !isValidUnicodeNoNul(target)) return null;
    if (typeof replacement !== "string" || !isValidUnicodeNoNul(replacement) || replacement === target) return null;
    seenPaths.add(p);
    files.push({ path: p, expected_sha256: sha, target, replacement });
  }
  const compact = JSON.stringify({ files });
  if (utf8ByteLength(compact) > PROJECT_TASK_MAX_BYTES) return null;
  return { files, sig: scopeStr + "\u001e" + compact };
}

export function getEligibleTaskGrantTag(a) {
  if (!a || a.status !== "pending") return "";
  if (a.kind !== "external_tool") return "";
  if (!isApprovalReviewable(a)) return "";
  const ext = a.external_summary;
  if (!ext || typeof ext !== "object" || Array.isArray(ext)) return "";
  if (a.mandatory_approval) {
    if (ext.engine !== "project_test" || !normalizeProjectScope(ext.projectScope)) return "";
    if (isProjectTaskName(ext.originalName) && !normalizeProjectTaskPlan(ext.projectTaskPlan, ext.projectScope)) {
      return "";
    }
  } else if (ext.engine === "project_test") {
    return "";
  }
  return isValidTaskGrantTag(ext.taskGrantTag) ? ext.taskGrantTag : "";
}

export function canIssueTaskGrant(s) {
  if (!s || typeof s !== "object") return false;
  if (!s.online) return false;
  if (s.automationStop?.active) return false;
  if (s.mode === "readonly") return false;
  return true;
}

export function formatTaskGrantExpiry(expiresAt) {
  const remMs = expiresAt - Date.now();
  let clock = "";
  try {
    clock = new Date(expiresAt).toLocaleTimeString([], { hour12: false });
  } catch {}
  if (remMs <= 0) {
    return clock ? (clock + "（已过期）") : "已过期";
  }
  const sec = Math.ceil(remMs / 1000);
  const m = Math.floor(sec / 60);
  const s = sec % 60;
  const left = m > 0 ? (m + "分" + String(s).padStart(2, "0") + "秒") : (s + "秒");
  return clock ? (clock + "（剩 " + left + "）") : ("剩 " + left);
}

export function approvalActionKey(ctx, id) {
  return String(ctx?.deviceId || "") + ":" + String(ctx?.seq || 0) + ":" + String(id || "");
}

export function approvalKindLabel(kind) {
  if (kind === "batch_tools") return "batch_tools";
  if (kind === "edit_verify") return "edit_verify";
  if (kind === "delete_file") return "delete_file";
  if (kind === "external_tool") return "external_tool";
  return "run_command";
}

function appendKvMetaRow(parent, label, value) {
  if (!value) return;
  const row = document.createElement("div");
  row.className = "ap-detail-row";
  const lbl = document.createElement("span");
  lbl.className = "ap-detail-label";
  lbl.textContent = label + ": ";
  const val = document.createElement("span");
  val.className = "mono ap-detail-val";
  val.textContent = String(value);
  row.appendChild(lbl);
  row.appendChild(val);
  parent.appendChild(row);
}

export function renderProjectScopeBox(parent, scopeStr, { isProjectTask = false, touchedPaths = null } = {}) {
  if (!scopeStr) {
    const badScopeEl = document.createElement("div");
    badScopeEl.className = "ap-tg-blocked-note";
    badScopeEl.textContent = isProjectTask
      ? "项目作用域缺失或格式非法，禁止批准执行，请点击拒绝。"
      : "范围缺失或格式非法，后端将拒绝执行。";
    parent.appendChild(badScopeEl);
    return;
  }
  const scopeLines = scopeStr.split("\n");
  const entryPath = scopeLines[0];
  const mutableFiles = scopeLines.slice(1);
  const container = isProjectTask ? document.createElement("div") : parent;
  if (isProjectTask) container.className = "ap-pt-scope-box";
  appendKvMetaRow(container, isProjectTask ? "固定入口（禁改）" : "固定入口", entryPath);
  appendKvMetaRow(
    container,
    (isProjectTask ? "全部可编辑文件 (" : "可变实现文件 (") + mutableFiles.length + ")",
    mutableFiles.length ? mutableFiles.join(" · ") : "(无)"
  );
  if (mutableFiles.length) {
    const filesPre = document.createElement("pre");
    filesPre.className = isProjectTask ? "ap-pt-files-list" : "code-block";
    filesPre.textContent = isProjectTask
      ? mutableFiles
          .map((p) => (touchedPaths && touchedPaths.has(p) ? "[本次补丁] " : "[可编辑]   ") + p)
          .join("\n")
      : mutableFiles.join("\n");
    container.appendChild(filesPre);
  }
  if (isProjectTask) parent.appendChild(container);
}

export function buildApprovalStepNode(st) {
  const card = document.createElement("div");
  card.className = "ap-step-card";

  const head = document.createElement("div");
  head.className = "ap-step-head";

  const idxSpan = document.createElement("span");
  idxSpan.className = "mono ap-step-idx";
  idxSpan.textContent = "#" + String(st.index || "") + (st.id ? (" · " + String(st.id)) : "");
  head.appendChild(idxSpan);

  const toolSpan = document.createElement("strong");
  toolSpan.className = "mono";
  toolSpan.textContent = String(st.tool || "");
  head.appendChild(toolSpan);

  const riskSpan = document.createElement("span");
  const riskCls = st.riskLevel === "high" ? "high" : (st.riskLevel === "safe" ? "safe" : "");
  riskSpan.className = "risk-mark" + (riskCls ? " " + riskCls : "");
  riskSpan.textContent = String(st.riskLevel || "moderate");
  head.appendChild(riskSpan);

  const writeBadge = document.createElement("span");
  const wMode = String(st.writeMode || (st.isWrite ? "write" : "read"));
  writeBadge.className = "ap-write-badge is-" + wMode;
  writeBadge.textContent = String(st.writeLabel || (st.isWrite ? "写入" : "只读"));
  head.appendChild(writeBadge);

  card.appendChild(head);

  if (st.target) appendKvMetaRow(card, "目标/路径", st.target);
  if (st.cwd) appendKvMetaRow(card, "工作目录 (cwd)", st.cwd);

  if (st.command) {
    const cmdLabel = document.createElement("div");
    cmdLabel.className = "muted ap-sub-label";
    cmdLabel.textContent = st.tool === "run_command" ? "完整命令:" : "完整校验命令:";
    card.appendChild(cmdLabel);
    const pre = document.createElement("pre");
    pre.className = "code-block ap-step-code";
    pre.textContent = String(st.command);
    card.appendChild(pre);
  }

  if (st.argsPreview) {
    const argLabel = document.createElement("div");
    argLabel.className = "muted ap-sub-label";
    argLabel.textContent = "关键参数:";
    card.appendChild(argLabel);
    const argPre = document.createElement("pre");
    argPre.className = "code-block ap-step-code";
    let formatted = String(st.argsPreview);
    try {
      formatted = JSON.stringify(JSON.parse(formatted), null, 2);
    } catch {}
    argPre.textContent = formatted;
    card.appendChild(argPre);
  }

  if (st.bodyOmitted && st.bodyNote) {
    const noteEl = document.createElement("div");
    noteEl.className = "ap-omitted-note";
    noteEl.textContent = "说明: " + String(st.bodyNote);
    card.appendChild(noteEl);
  }

  if (Array.isArray(st.matchedRules) && st.matchedRules.length > 0) {
    const rulesEl = document.createElement("div");
    rulesEl.className = "muted ap-step-rules";
    rulesEl.textContent = "命中规则: " + st.matchedRules.join(", ");
    card.appendChild(rulesEl);
  }

  return card;
}

function renderBatchToolsDetails(item, a) {
  const bMeta = a.batch_meta || {};
  const summaryEl = document.createElement("div");
  summaryEl.className = "muted ap-batch-summary";
  summaryEl.textContent =
    "批量操作共 " +
    String(a.display_steps.length) +
    " 步 · 模式: " +
    (bMeta.mode === "parallel" ? "parallel" : "sequential") +
    " · 失败即停: " +
    (bMeta.stopOnError === false ? "否" : "是");
  item.appendChild(summaryEl);

  const stepsWrap = document.createElement("div");
  stepsWrap.className = "ap-steps-list";
  for (let i = 0; i < a.display_steps.length; i++) {
    stepsWrap.appendChild(buildApprovalStepNode(a.display_steps[i]));
  }
  item.appendChild(stepsWrap);
}

function renderEditVerifyDetails(item, a) {
  const es = a.edit_summary;
  const filesText = Array.isArray(es.files) ? es.files.join(", ") : "";
  appendKvMetaRow(item, "写入目标", filesText);
  if (es.verifyCwd) appendKvMetaRow(item, "校验目录 (cwd)", es.verifyCwd);
  const cmdLabel = document.createElement("div");
  cmdLabel.className = "muted ap-sub-label";
  cmdLabel.textContent = "完整校验命令:";
  item.appendChild(cmdLabel);
  const pre = document.createElement("pre");
  pre.className = "code-block";
  pre.textContent = String(es.verifyCmd || a.command || "");
  item.appendChild(pre);
  if (es.contentOmitted && es.contentNote) {
    const noteEl = document.createElement("div");
    noteEl.className = "ap-omitted-note";
    noteEl.textContent = "说明: " + String(es.contentNote);
    item.appendChild(noteEl);
  }
}

function renderProjectTaskPlanCards(item, ptPlan) {
  const planWrap = document.createElement("div");
  planWrap.className = "ap-pt-plan-list";
  for (let i = 0; i < ptPlan.files.length; i++) {
    const f = ptPlan.files[i];
    const card = document.createElement("div");
    card.className = "ap-pt-file";

    const head = document.createElement("div");
    head.className = "ap-pt-file-head";
    const idxSpan = document.createElement("span");
    idxSpan.className = "mono ap-step-idx";
    idxSpan.textContent = "#" + String(i + 1);
    const pathSpan = document.createElement("strong");
    pathSpan.className = "mono";
    pathSpan.textContent = f.path;
    const shaSpan = document.createElement("span");
    shaSpan.className = "mono ap-pt-sha";
    shaSpan.textContent = "expected_sha256: " + f.expected_sha256;
    head.appendChild(idxSpan);
    head.appendChild(pathSpan);
    head.appendChild(shaSpan);
    card.appendChild(head);

    const tgtLabel = document.createElement("div");
    tgtLabel.className = "muted ap-sub-label";
    tgtLabel.textContent = "目标原文 (target，完整，共 " + f.target.length + " 字符):";
    const tgtPre = document.createElement("pre");
    tgtPre.className = "code-block ap-pt-patch-code ap-pt-target";
    tgtPre.textContent = f.target;
    card.appendChild(tgtLabel);
    card.appendChild(tgtPre);

    const repLabel = document.createElement("div");
    repLabel.className = "muted ap-sub-label";
    repLabel.textContent = "替换为 (replacement，完整，共 " + f.replacement.length + " 字符):";
    const repPre = document.createElement("pre");
    repPre.className = "code-block ap-pt-patch-code ap-pt-replacement";
    repPre.textContent = f.replacement;
    card.appendChild(repLabel);
    card.appendChild(repPre);

    planWrap.appendChild(card);
  }
  item.appendChild(planWrap);
}

function renderProjectTaskDetails(item, a, ext, ctx) {
  const apIdStr = String(a.id || "");
  const scopeStr = normalizeProjectScope(ext.projectScope);
  const ptPlan = a.status === "pending" && isApprovalReviewable(a)
    ? normalizeProjectTaskPlan(ext.projectTaskPlan, scopeStr)
    : null;
  const touchedPaths = new Set(ptPlan ? ptPlan.files.map((f) => f.path) : []);
  renderProjectScopeBox(item, scopeStr, { isProjectTask: true, touchedPaths });

  const boundaryEl = document.createElement("div");
  boundaryEl.className = "ap-pt-boundary-note";
  boundaryEl.textContent = getEligibleTaskGrantTag(a)
    ? "受限编辑+测试（非只读）：单次批准仅执行本次完整补丁 1 次；若额外勾选任务复用授权，5 分钟内（不续期，受独占会话到期与本机单调时钟双限）最多再免批 3 次（共 1+3 次），后续可变更上述全部可编辑文件清单内的补丁与基准哈希，但每次仍严格校验；entry 始终禁改；基础设施/CAS/超时/权限错误会立即撤销。"
    : "受限编辑+测试（非只读）：本次仅支持单次人工审批（共执行 1 次），entry 始终禁改；通过测试且事务成功后才写入，失败不伪称未写入；结果不可作提权凭据。";
  item.appendChild(boundaryEl);

  const ptState = { ptPlan, ptConsentChecked: false };
  if (a.status !== "pending") {
    const histNote = document.createElement("div");
    histNote.className = "ap-omitted-note";
    histNote.textContent = "历史记录不保存补丁原文（仅保留作用域与安全摘要）。";
    item.appendChild(histNote);
    return ptState;
  }

  if (!ptPlan) {
    const missEl = document.createElement("div");
    missEl.className = "ap-legacy-warn";
    missEl.textContent = "缺少完整有效补丁计划（或补丁/作用域/大小校验未通过），禁止批准执行，请点击拒绝。";
    item.appendChild(missEl);
    ctx.checkedProjectTaskConsents.delete(apIdStr);
    ctx.syncProjectTaskButtons(ptState);
    return ptState;
  }

  renderProjectTaskPlanCards(item, ptPlan);

  const devId = ctx.getCurrentDeviceId();
  const seq = ctx.getDeviceLoadSeq();
  const savedConsent = ctx.checkedProjectTaskConsents.get(apIdStr);
  ptState.ptConsentChecked = Boolean(
    savedConsent &&
    savedConsent.deviceId === devId &&
    savedConsent.seq === seq &&
    savedConsent.planSig === ptPlan.sig
  );
  if (!ptState.ptConsentChecked && savedConsent) {
    ctx.checkedProjectTaskConsents.delete(apIdStr);
  }

  const consentBox = document.createElement("div");
  consentBox.className = "ap-pt-consent-box";
  const consentLbl = document.createElement("label");
  consentLbl.className = "ap-pt-consent-label";
  const ptConsentChk = document.createElement("input");
  ptConsentChk.type = "checkbox";
  ptConsentChk.className = "ap-pt-consent";
  ptConsentChk.dataset.ptConsent = apIdStr;
  ptConsentChk.checked = ptState.ptConsentChecked;
  ptConsentChk.disabled = ctx.busy;
  const consentTxt = document.createElement("span");
  consentTxt.textContent = "我已审阅上述完整补丁、禁改入口与全部可编辑文件清单，明确同意按此补丁执行（projectTaskConsent，非只读）";
  consentLbl.appendChild(ptConsentChk);
  consentLbl.appendChild(consentTxt);
  consentBox.appendChild(consentLbl);
  item.appendChild(consentBox);

  ptConsentChk.addEventListener("change", () => {
    ptState.ptConsentChecked = Boolean(ptConsentChk.checked);
    if (ptState.ptConsentChecked && ptState.ptPlan) {
      ctx.checkedProjectTaskConsents.set(apIdStr, {
        deviceId: ctx.getCurrentDeviceId(),
        seq: ctx.getDeviceLoadSeq(),
        planSig: ptState.ptPlan.sig,
      });
    } else {
      ctx.checkedProjectTaskConsents.delete(apIdStr);
    }
    ctx.syncProjectTaskButtons(ptState);
  });
  ctx.syncProjectTaskButtons(ptState);
  return ptState;
}

function renderProjectTestDetails(item, ext) {
  renderProjectScopeBox(item, normalizeProjectScope(ext.projectScope), { isProjectTask: false });
  const warnEl = document.createElement("div");
  warnEl.className = "ap-omitted-note";
  warnEl.textContent = "受限测试（非只读）：将在隔离沙箱运行固定入口；单次批准仅执行 1 次，开启临时授权后修改上述已列出实现文件仍可重跑；结果仅供开发者参考，不可作提权或发布凭据。";
  item.appendChild(warnEl);
}

function renderTaskGrantOptInBox(item, tgTag, { isProjectTask, isProjectTest, apIdStr, ptState, refs, ctx }) {
  const copy = getTaskGrantCopy(isProjectTask, isProjectTest);
  const box = document.createElement("div");
  box.className = "ap-task-grant-box";

  const tgHead = document.createElement("div");
  tgHead.className = "ap-tg-head";
  const tgTitle = document.createElement("strong");
  tgTitle.className = "ap-tg-title";
  tgTitle.textContent = copy.title;
  tgHead.appendChild(tgTitle);
  const tgTagEl = document.createElement("span");
  tgTagEl.className = "ap-tg-tag mono";
  tgTagEl.textContent = tgTag;
  tgHead.appendChild(tgTagEl);
  box.appendChild(tgHead);

  const detail1 = document.createElement("div");
  detail1.className = "ap-tg-detail";
  detail1.textContent = "任务标记: " + tgTag + copy.detail1Suffix;
  box.appendChild(detail1);

  const detail2 = document.createElement("div");
  detail2.className = "ap-tg-detail";
  detail2.textContent = copy.detail2;
  box.appendChild(detail2);

  const curState = ctx.getCurrentState();
  const canGrant = canIssueTaskGrant(curState);
  if (!canGrant) {
    const blocked = document.createElement("div");
    blocked.className = "ap-tg-blocked-note";
    blocked.textContent = curState?.automationStop?.active
      ? "当前设备已紧急停止，不可授予临时授权。"
      : (!curState?.online
        ? "当前设备离线/失联，不可授予临时授权。"
        : "当前为 ReadOnly（只读）模式，不可授予临时授权。");
    box.appendChild(blocked);
  }

  const devId = ctx.getCurrentDeviceId();
  const seq = ctx.getDeviceLoadSeq();
  const savedOpt = ctx.checkedTaskGrantOptIns.get(apIdStr);
  const isChecked = Boolean(
    canGrant &&
    savedOpt &&
    savedOpt.deviceId === devId &&
    savedOpt.seq === seq &&
    savedOpt.tag === tgTag
  );
  if (!isChecked && savedOpt) {
    ctx.checkedTaskGrantOptIns.delete(apIdStr);
  }

  const controls = document.createElement("div");
  controls.className = "ap-tg-controls";

  const lbl = document.createElement("label");
  lbl.className = "ap-tg-check";
  const chk = document.createElement("input");
  chk.type = "checkbox";
  chk.className = "ap-tg-optin";
  chk.dataset.tgOptin = apIdStr;
  chk.dataset.tgTag = tgTag;
  chk.checked = isChecked;
  chk.disabled = !canGrant;
  refs.tgOptChkRef = chk;

  const lblTxt = document.createElement("span");
  lblTxt.textContent = copy.optInLabel;
  lbl.appendChild(chk);
  lbl.appendChild(lblTxt);

  const tgBtn = document.createElement("button");
  tgBtn.type = "button";
  tgBtn.className = "sec compact ap-tg-approve-btn";
  tgBtn.dataset.apId = apIdStr;
  tgBtn.dataset.dec = "approve-task-grant";
  tgBtn.dataset.tgTag = tgTag;
  tgBtn.textContent = "批准并临时授权";
  tgBtn.disabled = !canGrant || !isChecked || ctx.busy || (isProjectTask && (!ptState.ptPlan || !ptState.ptConsentChecked));
  refs.tgBtnRef = tgBtn;

  chk.addEventListener("change", () => {
    const allow = canIssueTaskGrant(ctx.getCurrentState());
    if (!allow) {
      chk.checked = false;
      ctx.checkedTaskGrantOptIns.delete(apIdStr);
      tgBtn.disabled = true;
      return;
    }
    if (chk.checked) {
      ctx.checkedTaskGrantOptIns.set(apIdStr, {
        deviceId: ctx.getCurrentDeviceId(),
        seq: ctx.getDeviceLoadSeq(),
        tag: tgTag,
      });
    } else {
      ctx.checkedTaskGrantOptIns.delete(apIdStr);
    }
    const nowBusy = ctx.isBusyNow();
    tgBtn.disabled = !chk.checked || nowBusy || (isProjectTask && (!ptState.ptPlan || !ptState.ptConsentChecked));
  });

  controls.appendChild(lbl);
  controls.appendChild(tgBtn);
  box.appendChild(controls);
  item.appendChild(box);
}

function renderExternalToolDetails(item, a, approveBtnRef, runtimeCtx) {
  const ext = a.external_summary;
  const isProjectTest = ext.engine === "project_test";
  const isProjectTask = isProjectTaskApproval(a);
  const infoParts = [
    "服务: " + String(ext.serverId || "hub"),
    "引擎: " + String(ext.engine || "external"),
    "工具: " + String(ext.name || ""),
  ];
  if (ext.originalName && isProjectTask) infoParts.push("原名: " + String(ext.originalName));
  if (ext.taskId) infoParts.push("task_id: " + String(ext.taskId));
  appendKvMetaRow(item, "调用身份", infoParts.join(" · "));

  const apIdStr = String(a.id || "");
  const isBusyNow = () =>
    runtimeCtx.inFlightApprovalKeys.has(
      String(runtimeCtx.getCurrentDeviceId() || "") + ":" + String(runtimeCtx.getDeviceLoadSeq() || 0) + ":" + apIdStr
    );
  const refs = { tgBtnRef: null, tgOptChkRef: null };
  const ctx = {
    ...runtimeCtx,
    busy: isBusyNow(),
    isBusyNow,
    syncProjectTaskButtons: (ptState) => {
      if (!isProjectTask) return;
      const canApproveSingle = Boolean(
        ptState.ptPlan && ptState.ptConsentChecked && isApprovalReviewable(a) && !ctx.busy
      );
      if (approveBtnRef) {
        approveBtnRef.disabled = !canApproveSingle;
        if (!ptState.ptPlan) {
          approveBtnRef.title = "缺少完整有效补丁计划，禁止批准，请点击拒绝";
        } else if (!ptState.ptConsentChecked) {
          approveBtnRef.title = "请先勾选下方补丁审阅确认框 (projectTaskConsent)";
        } else {
          approveBtnRef.title = "";
        }
      }
      if (refs.tgBtnRef) {
        const allowGrant = canIssueTaskGrant(runtimeCtx.getCurrentState());
        refs.tgBtnRef.disabled =
          !allowGrant ||
          !ptState.ptPlan ||
          !ptState.ptConsentChecked ||
          !Boolean(refs.tgOptChkRef?.checked) ||
          isBusyNow();
      }
    },
  };

  let ptState = { ptPlan: null, ptConsentChecked: false };
  if (isProjectTask) {
    ptState = renderProjectTaskDetails(item, a, ext, ctx);
  } else if (isProjectTest) {
    renderProjectTestDetails(item, ext);
  } else if (ext.redactArgs) {
    const privEl = document.createElement("div");
    privEl.className = "ap-omitted-note";
    privEl.textContent = "隐私保护: 敏感填充值与 URL 查询参数已脱敏，原始执行载荷仅保存在短期内存；批准后按原值一次性派发。";
    item.appendChild(privEl);
  }

  if (!isProjectTask) {
    const pre = document.createElement("pre");
    pre.className = "code-block";
    pre.textContent = isProjectTest ? "{} (固定空参数)" : JSON.stringify(ext.args || {}, null, 2);
    item.appendChild(pre);
  }

  const tgTag = getEligibleTaskGrantTag(a);
  if (tgTag) {
    renderTaskGrantOptInBox(item, tgTag, {
      isProjectTask,
      isProjectTest,
      apIdStr,
      ptState,
      refs,
      ctx,
    });
  }
}

function renderDefaultApprovalDetails(item, a) {
  if (a.kind === "delete_file") {
    const delPath = a.delete_summary?.path || "";
    if (delPath) appendKvMetaRow(item, "删除目标（写入/删除）", delPath);
  } else if (a.kind === "command") {
    if (a.cwd) appendKvMetaRow(item, "工作目录 (cwd)", a.cwd);
    if (a.command_summary?.commandLen) {
      appendKvMetaRow(item, "完整命令长度", String(a.command_summary.commandLen) + " 字符");
    }
  }
  const pre = document.createElement("pre");
  pre.className = "code-block";
  pre.textContent = String(a.command || "");
  item.appendChild(pre);
}

export function buildApprovalNode(a, runtimeOpts = {}) {
  const runtimeCtx = {
    getCurrentState: runtimeOpts.getCurrentState || (() => null),
    getCurrentDeviceId: runtimeOpts.getCurrentDeviceId || (() => ""),
    getDeviceLoadSeq: runtimeOpts.getDeviceLoadSeq || (() => 0),
    checkedTaskGrantOptIns: runtimeOpts.checkedTaskGrantOptIns || new Map(),
    checkedProjectTaskConsents: runtimeOpts.checkedProjectTaskConsents || new Map(),
    inFlightApprovalKeys: runtimeOpts.inFlightApprovalKeys || new Set(),
  };
  const reviewable = isApprovalReviewable(a);

  const item = document.createElement("div");
  item.className = "list-item ap-card";
  const top = document.createElement("div");
  top.className = "item-top";

  const meta = document.createElement("div");
  meta.className = "item-meta";

  const riskSpan = document.createElement("span");
  const riskCls = a.risk_level === "high" ? "high" : (a.risk_level === "safe" ? "safe" : "");
  riskSpan.className = "risk-mark" + (riskCls ? " " + riskCls : "");
  riskSpan.textContent = a.risk_level || "";
  meta.appendChild(riskSpan);

  const kindSpan = document.createElement("span");
  kindSpan.className = "srv-badge";
  kindSpan.textContent = approvalKindLabel(a.kind);
  meta.appendChild(kindSpan);

  if (a.mandatory_approval) {
    const mandSpan = document.createElement("span");
    mandSpan.className = "srv-badge mandatory";
    mandSpan.textContent = "强制人工审批";
    mandSpan.title = "网关强制人工审批，不可被全局 Bypass 或工具直通降级";
    meta.appendChild(mandSpan);
  }

  if (!reviewable) {
    const legSpan = document.createElement("span");
    legSpan.className = "srv-badge error";
    legSpan.textContent = "详情不完整/旧版";
    meta.appendChild(legSpan);
  }

  const idSpan = document.createElement("span");
  idSpan.className = "mono";
  idSpan.textContent = a.id || "";
  meta.appendChild(idSpan);

  const statusSpan = document.createElement("span");
  const statusCls = a.status === "executed" ? "ok" : String(a.status || "");
  statusSpan.className = "state-txt " + statusCls;
  statusSpan.textContent = a.status || "";
  meta.appendChild(statusSpan);

  if (a.status === "pending" && Number.isFinite(Number(a.expires_at))) {
    const expSpan = document.createElement("span");
    expSpan.className = "muted";
    try {
      expSpan.textContent = "过期: " + new Date(Number(a.expires_at)).toLocaleTimeString([], { hour12: false });
    } catch {}
    meta.appendChild(expSpan);
  }

  top.appendChild(meta);

  let approveBtnRef = null;
  if (a.status === "pending") {
    const actions = document.createElement("div");
    actions.className = "row-actions";

    const approveBtn = document.createElement("button");
    approveBtn.type = "button";
    approveBtn.className = "ok compact";
    approveBtn.dataset.apId = a.id || "";
    approveBtn.dataset.dec = "approve";
    if (!reviewable) {
      approveBtn.disabled = true;
      approveBtn.title = "旧版或不可完整审核的待审批项，后端将拒绝执行，请点击拒绝后重新发起";
    }
    approveBtn.textContent = "允许并执行";
    approveBtnRef = approveBtn;

    const rejectBtn = document.createElement("button");
    rejectBtn.type = "button";
    rejectBtn.className = "danger-outline compact";
    rejectBtn.dataset.apId = a.id || "";
    rejectBtn.dataset.dec = "reject";
    rejectBtn.textContent = "拒绝";

    actions.appendChild(approveBtn);
    actions.appendChild(rejectBtn);
    top.appendChild(actions);
  }

  item.appendChild(top);

  if (a.reason) {
    const reasonEl = document.createElement("div");
    reasonEl.className = "ap-reason";
    reasonEl.textContent = "用途: " + String(a.reason);
    item.appendChild(reasonEl);
  }

  if (a.policy_note) {
    const pNote = document.createElement("div");
    pNote.className = "ap-policy-note";
    pNote.textContent = String(a.policy_note);
    item.appendChild(pNote);
  }

  if (!reviewable) {
    const warnEl = document.createElement("div");
    warnEl.className = "ap-legacy-warn";
    warnEl.textContent = String(a.legacy_notice || "此待审批记录缺乏完整不可变绑定信息，禁止批准执行，请拒绝并重新发起。");
    item.appendChild(warnEl);
  }

  if (a.kind === "batch_tools" && Array.isArray(a.display_steps) && a.display_steps.length > 0) {
    renderBatchToolsDetails(item, a);
    return item;
  }
  if (a.kind === "edit_verify" && a.edit_summary) {
    renderEditVerifyDetails(item, a);
    return item;
  }
  if (a.kind === "external_tool" && a.external_summary) {
    renderExternalToolDetails(item, a, approveBtnRef, runtimeCtx);
    return item;
  }
  renderDefaultApprovalDetails(item, a);
  return item;
}

export function createApprovalsController(deps) {
  let activeTaskGrantCtx = null;
  let taskGrantTimer = null;
  let taskGrantTickExpiresAt = 0;
  let revokeTaskGrantInFlight = false;
  let knownPendingIds = null;
  const checkedTaskGrantOptIns = new Map();
  const checkedProjectTaskConsents = new Map();
  const inFlightApprovalKeys = new Set();

  const runtimeOpts = {
    getCurrentState: deps.getCurrentState,
    getCurrentDeviceId: deps.getCurrentDeviceId,
    getDeviceLoadSeq: deps.getDeviceLoadSeq,
    checkedTaskGrantOptIns,
    checkedProjectTaskConsents,
    inFlightApprovalKeys,
  };

  const buildNode = (a) => buildApprovalNode(a, runtimeOpts);

  const clearTaskGrantTimer = () => {
    if (taskGrantTimer) {
      clearInterval(taskGrantTimer);
      taskGrantTimer = null;
    }
  };

  const reset = () => {
    knownPendingIds = null;
    activeTaskGrantCtx = null;
    revokeTaskGrantInFlight = false;
    taskGrantTickExpiresAt = 0;
    clearTaskGrantTimer();
    checkedTaskGrantOptIns.clear();
    checkedProjectTaskConsents.clear();
    inFlightApprovalKeys.clear();

    const tgBarEl = document.getElementById("taskGrantBar");
    if (tgBarEl) {
      tgBarEl.classList.add("hidden");
      tgBarEl.classList.remove("is-blocked", "is-expired");
    }
    for (const tgId of ["taskGrantTool", "taskGrantTag", "taskGrantExpires"]) {
      const el = document.getElementById(tgId);
      if (el) el.textContent = "";
    }
    const tgRemEl = document.getElementById("taskGrantRemaining");
    if (tgRemEl) tgRemEl.textContent = "0";
    const tgRevBtn = document.getElementById("btnRevokeTaskGrant");
    if (tgRevBtn) tgRevBtn.disabled = true;
  };

  const renderTaskGrantBar = (s) => {
    const bar = document.getElementById("taskGrantBar");
    if (!bar) return;
    const titleEl = document.getElementById("taskGrantTitle");
    const statusEl = document.getElementById("taskGrantStatus");
    const toolEl = document.getElementById("taskGrantTool");
    const tagEl = document.getElementById("taskGrantTag");
    const remEl = document.getElementById("taskGrantRemaining");
    const expEl = document.getElementById("taskGrantExpires");
    const noteEl = document.getElementById("taskGrantNote");
    const revokeBtn = document.getElementById("btnRevokeTaskGrant");

    const grant = normalizeTaskGrant(s?.taskGrant);
    if (!grant) {
      clearTaskGrantTimer();
      activeTaskGrantCtx = null;
      bar.classList.add("hidden");
      bar.classList.remove("is-blocked", "is-expired");
      if (titleEl) titleEl.textContent = "当前生效的任务级临时授权";
      if (toolEl) toolEl.textContent = "";
      if (tagEl) tagEl.textContent = "";
      if (remEl) remEl.textContent = "0";
      if (expEl) expEl.textContent = "";
      if (revokeBtn) revokeBtn.disabled = true;
      return;
    }

    activeTaskGrantCtx = { deviceId: deps.getCurrentDeviceId(), seq: deps.getDeviceLoadSeq(), id: grant.id };
    const expired = Date.now() >= grant.expiresAt;
    const isStopped = Boolean(s?.automationStop?.active);
    const isOffline = !s?.online;
    const isReadonly = s?.mode === "readonly";
    const exhausted = grant.remaining <= 0;
    const isProjectTaskGrant = grant.kind === "project_test" && grant.projectTaskEdits === true;

    if (titleEl) {
      titleEl.textContent = isProjectTaskGrant
        ? "当前生效的受限项目任务授权（允许编辑）"
        : "当前生效的任务级临时授权";
    }

    bar.classList.remove("hidden");
    bar.classList.toggle("is-blocked", isStopped || isOffline || isReadonly);
    bar.classList.toggle("is-expired", !isStopped && !isOffline && !isReadonly && (expired || exhausted));

    if (toolEl) toolEl.textContent = grant.tool;
    if (tagEl) tagEl.textContent = grant.tag;
    if (remEl) remEl.textContent = String(grant.remaining);
    if (expEl) expEl.textContent = formatTaskGrantExpiry(grant.expiresAt);

    if (statusEl && noteEl) {
      if (isStopped) {
        statusEl.textContent = "已随停止阻断";
        statusEl.className = "srv-badge error";
        noteEl.textContent = "设备处于紧急停止锁，该临时授权已不可用于新执行；可点击撤销清理记录。";
      } else if (isOffline) {
        statusEl.textContent = "离线/失联待核实";
        statusEl.className = "srv-badge error";
        noteEl.textContent = "设备当前离线或失联，无法确认本机客户端授权状态；撤销需等待服务端响应确认。";
      } else if (isReadonly) {
        statusEl.textContent = "只读已阻断";
        statusEl.className = "srv-badge";
        noteEl.textContent = "ReadOnly 只读模式下不会放行临时授权查询；可点击撤销清理记录。";
      } else if (expired) {
        statusEl.textContent = "已过期";
        statusEl.className = "srv-badge error";
        noteEl.textContent = "本地时间已超过过期时间，授权应已失效；如需清理记录请点击撤销或刷新核对。";
      } else if (exhausted) {
        statusEl.textContent = "剩余 0 次（已耗尽）";
        statusEl.className = "srv-badge";
        noteEl.textContent = "后续免批次数已耗尽，新请求将回到原审批流程；可点击撤销提前清理。";
      } else {
        const isProjectTestGrant =
          grant.kind === "project_test" ||
          (Array.isArray(s?.externalToolsState) &&
            s.externalToolsState.some((t) => t?.name === grant.tool && t?.engine === "project_test"));
        statusEl.textContent = "生效中";
        statusEl.className = "srv-badge ok";
        noteEl.textContent = getTaskGrantCopy(isProjectTaskGrant, isProjectTestGrant).barNote;
      }
    }

    if (revokeBtn) {
      revokeBtn.disabled = !deps.isDeviceReady() || revokeTaskGrantInFlight;
    }

    taskGrantTickExpiresAt = grant.expiresAt;
    if (expired) {
      clearTaskGrantTimer();
    } else if (!taskGrantTimer) {
      taskGrantTimer = setInterval(() => {
        const curState = deps.getCurrentState();
        if (!curState) {
          clearTaskGrantTimer();
          return;
        }
        const curGrant = normalizeTaskGrant(curState.taskGrant);
        if (!curGrant || curGrant.expiresAt !== taskGrantTickExpiresAt || Date.now() >= curGrant.expiresAt) {
          renderTaskGrantBar(curState);
          return;
        }
        const curExpEl = document.getElementById("taskGrantExpires");
        if (curExpEl) curExpEl.textContent = formatTaskGrantExpiry(curGrant.expiresAt);
      }, 1000);
    }
  };

  const renderApprovalsSection = (s) => {
    const aps = s.approvals || [];
    const pendingItems = aps.filter((a) => a.status === "pending");
    const devId = deps.getCurrentDeviceId();
    const seq = deps.getDeviceLoadSeq();

    const activePtPlans = new Map();
    for (let i = 0; i < pendingItems.length; i++) {
      const item = pendingItems[i];
      if (isProjectTaskApproval(item) && isApprovalReviewable(item)) {
        const plan = normalizeProjectTaskPlan(item.external_summary?.projectTaskPlan, item.external_summary?.projectScope);
        if (plan) activePtPlans.set(String(item.id || ""), plan.sig);
      }
    }
    for (const [apId, saved] of checkedProjectTaskConsents.entries()) {
      if (!activePtPlans.has(apId) || activePtPlans.get(apId) !== saved.planSig || saved.deviceId !== devId || saved.seq !== seq) {
        checkedProjectTaskConsents.delete(apId);
      }
    }

    const canGrantNow = canIssueTaskGrant(s);
    if (!canGrantNow) {
      checkedTaskGrantOptIns.clear();
    } else {
      const activeEligible = new Map();
      for (let i = 0; i < pendingItems.length; i++) {
        const tg = getEligibleTaskGrantTag(pendingItems[i]);
        if (tg) activeEligible.set(String(pendingItems[i].id || ""), tg);
      }
      for (const [apId, saved] of checkedTaskGrantOptIns.entries()) {
        if (!activeEligible.has(apId) || activeEligible.get(apId) !== saved.tag || saved.deviceId !== devId || saved.seq !== seq) {
          checkedTaskGrantOptIns.delete(apId);
        }
      }
    }

    const pendingCount = pendingItems.length;
    const nextTitle = pendingCount > 0 ? ("(" + pendingCount + ") 待审批 - GeminiMcpHub 控制台") : "GeminiMcpHub 控制台";
    if (document.title !== nextTitle) document.title = nextTitle;

    const approvalSec = document.getElementById("approvalSection");
    if (approvalSec) approvalSec.classList.toggle("is-amber", pendingCount > 0);

    const nextPendingIds = new Set(pendingItems.map((a) => a.id));
    if (knownPendingIds === null) {
      knownPendingIds = nextPendingIds;
    } else {
      const fresh = pendingItems.filter((a) => !knownPendingIds.has(a.id));
      knownPendingIds = nextPendingIds;
      if (fresh.length && "Notification" in window && Notification.permission === "granted") {
        const first = fresh[0];
        try {
          const n = new Notification("GeminiMcpHub 待审批操作 (" + fresh.length + ")", {
            body: (first.reason ? ("用途: " + String(first.reason) + " — ") : "") + String(first.command || "").slice(0, 100),
            tag: "geminimcp-hub-approval",
          });
          n.onclick = () => { window.focus(); n.close(); };
        } catch {}
      }
    }

    const apItemKey = (a) => String(a.id || "");
    const apItemSig = (a) => {
      const tgTag = getEligibleTaskGrantTag(a);
      return [
        String(a.id || ""),
        String(a.status || ""),
        String(a.resolved_at || ""),
        String(a.expires_at || ""),
        a.mandatory_approval ? "1" : "0",
        a.display_complete === false ? "0" : "1",
        a.is_legacy ? "1" : "0",
        String(a.command || ""),
        Array.isArray(a.display_steps) ? JSON.stringify(a.display_steps) : "",
        a.edit_summary ? JSON.stringify(a.edit_summary) : "",
        a.external_summary ? JSON.stringify(a.external_summary) : "",
        tgTag ? ("tg:" + tgTag + ":" + (canGrantNow ? "1" : "0")) : "",
      ].join("\u001e");
    };

    const sigs = deps.getSectionSigs();
    const approvalListEl = document.getElementById("approvalList");
    if (approvalListEl) {
      if (!pendingItems.length) {
        approvalListEl.classList.add("hidden");
        approvalListEl.replaceChildren();
        deps.setSectionSig("apPending", "__empty__");
      } else {
        approvalListEl.classList.remove("hidden");
        const pendingSig = pendingItems.map(apItemSig).join("\u001f");
        if (pendingSig !== sigs.apPending) {
          deps.setSectionSig("apPending", pendingSig);
          reconcileKeyedList(
            approvalListEl,
            pendingItems,
            apItemKey,
            apItemSig,
            buildNode,
            "暂无审批请求"
          );
        }
      }
    }

    const historyItems = aps.filter((a) => a.status !== "pending");
    const historyWrapEl = document.getElementById("approvalHistoryWrap");
    const historySummaryEl = document.getElementById("approvalHistorySummary");
    const historyListEl = document.getElementById("approvalHistoryList");
    if (historyWrapEl && historyListEl) {
      if (!historyItems.length) {
        historyWrapEl.classList.add("hidden");
        historyWrapEl.open = false;
        historyListEl.replaceChildren();
        deps.setSectionSig("apHistory", "__empty__");
      } else {
        historyWrapEl.classList.remove("hidden");
        if (historySummaryEl) {
          historySummaryEl.textContent = "近期审批历史（" + historyItems.length + " 条）";
        }
        const historySig = historyItems.map(apItemSig).join("\u001f");
        if (historySig !== sigs.apHistory) {
          deps.setSectionSig("apHistory", historySig);
          reconcileKeyedList(
            historyListEl,
            historyItems,
            apItemKey,
            apItemSig,
            buildNode,
            "暂无历史记录"
          );
        }
      }
    }
  };

  const submitApprovalDecision = async (id, { decision = "approve", taskGrant = false, tag = "", btn = null } = {}) => {
    const ctx = deps.captureActionContext();
    if (!ctx || !id) return;
    if (taskGrant) {
      if (!tag) return;
      if (!canIssueTaskGrant(ctx.state)) {
        deps.showToast("当前设备状态不可授予临时授权（离线、停止或只读）", true);
        return;
      }
    }
    const idStr = String(id);
    const ap = (ctx.state.approvals || []).find((x) => x && String(x.id || "") === idStr);
    if (taskGrant && (!ap || getEligibleTaskGrantTag(ap) !== tag)) {
      deps.showToast("该待审批项已不再支持临时授权，请刷新核对", true);
      return;
    }

    const effectiveDecision = taskGrant ? "approve" : decision;
    const isPt = effectiveDecision === "approve" && isProjectTaskApproval(ap);
    const body = taskGrant ? { decision: "approve", taskGrant: true } : { decision: effectiveDecision };
    const listEl = (isPt || taskGrant) ? document.getElementById("approvalList") : null;
    const ptChk = (isPt && listEl) ? listEl.querySelector('input[data-pt-consent="' + idStr + '"]') : null;
    const tgOptChk = listEl ? listEl.querySelector('input[data-tg-optin="' + idStr + '"]') : null;
    const apBtns = listEl ? Array.from(listEl.querySelectorAll('button[data-ap-id="' + idStr + '"]') ?? []) : [];
    const apApproveBtn = isPt ? (apBtns.find((b) => b.dataset.dec === "approve") || null) : null;
    const apGrantBtn = btn || apBtns.find((b) => b.dataset.dec === "approve-task-grant") || null;

    if (isPt) {
      const plan = isApprovalReviewable(ap)
        ? normalizeProjectTaskPlan(ap.external_summary?.projectTaskPlan, ap.external_summary?.projectScope)
        : null;
      if (!plan) {
        deps.showToast(
          taskGrant ? "缺少完整有效补丁计划，禁止批准并授权" : "缺少完整有效补丁计划，禁止批准，请点击拒绝",
          true
        );
        return;
      }
      const savedConsent = checkedProjectTaskConsents.get(idStr);
      if (
        !savedConsent ||
        savedConsent.deviceId !== ctx.deviceId ||
        savedConsent.seq !== ctx.seq ||
        savedConsent.planSig !== plan.sig ||
        !ptChk?.checked
      ) {
        deps.showToast("请先勾选补丁审阅确认框 (projectTaskConsent)", true);
        return;
      }
      body.projectTaskConsent = true;
    }

    if (taskGrant) {
      const savedOpt = checkedTaskGrantOptIns.get(idStr);
      if (
        !savedOpt ||
        savedOpt.deviceId !== ctx.deviceId ||
        savedOpt.seq !== ctx.seq ||
        savedOpt.tag !== tag ||
        (tgOptChk && !tgOptChk.checked)
      ) {
        deps.showToast("请先主动勾选确认临时授权范围", true);
        return;
      }
    }

    const key = approvalActionKey(ctx, idStr);
    if (inFlightApprovalKeys.has(key)) return;
    inFlightApprovalKeys.add(key);

    if (isPt || taskGrant) {
      if (apApproveBtn) apApproveBtn.disabled = true;
      if (apGrantBtn) apGrantBtn.disabled = true;
      if (ptChk) ptChk.disabled = true;
      if (taskGrant && tgOptChk) tgOptChk.disabled = true;
    }

    try {
      const res = await deps.api(
        "/api/admin/devices/" + encodeURIComponent(ctx.deviceId) + "/approvals/" + encodeURIComponent(idStr),
        {
          method: "POST",
          body: JSON.stringify(body),
        }
      );
      if (!deps.isSameActionContext(ctx)) return;
      checkedTaskGrantOptIns.delete(idStr);
      checkedProjectTaskConsents.delete(idStr);
      if (ptChk) ptChk.checked = false;
      if (tgOptChk) tgOptChk.checked = false;

      if (taskGrant) {
        if (Object.prototype.hasOwnProperty.call(res, "taskGrant")) {
          const normTg = normalizeTaskGrant(res.taskGrant);
          if (normTg) {
            const curState = deps.getCurrentState();
            if (curState && shouldApplyTaskGrant(curState.taskGrant, normTg, deps.revokedTaskGrantIds)) {
              deps.renderState({ ...curState, taskGrant: normTg });
            }
            deps.showToast("已批准执行并开启临时授权（5 分钟内最多再免批 3 次）");
          } else {
            deps.showToast("批准请求已返回，但未确认临时授权生效，请核对当前任务授权状态", true);
          }
        } else {
          deps.showToast("已提交批准与临时授权请求，等待设备状态确认生效");
        }
      } else {
        deps.showToast(effectiveDecision === "approve" ? "已批准并执行操作" : "已拒绝该操作");
      }
    } catch (err) {
      if (!deps.isSameActionContext(ctx)) return;
      if (isPt || taskGrant) {
        checkedProjectTaskConsents.delete(idStr);
        checkedTaskGrantOptIns.delete(idStr);
        if (ptChk) ptChk.checked = false;
        if (tgOptChk) tgOptChk.checked = false;
      }
      deps.showToast(taskGrant ? ("临时授权批准失败：" + err.message) : err.message, true);
    } finally {
      inFlightApprovalKeys.delete(key);
      if ((isPt || taskGrant) && deps.isSameActionContext(ctx)) {
        const allow = canIssueTaskGrant(deps.getCurrentState());
        const consentOn = Boolean(ptChk?.checked);
        if (taskGrant && tgOptChk) tgOptChk.disabled = !allow;
        if (ptChk) ptChk.disabled = false;
        if (apApproveBtn) apApproveBtn.disabled = !consentOn;
        if (apGrantBtn) apGrantBtn.disabled = !allow || !Boolean(tgOptChk?.checked) || (isPt && !consentOn);
      }
    }
  };

  const revokeTaskGrant = async () => {
    const ctx = deps.captureActionContext();
    const targetId = activeTaskGrantCtx && deps.isSameActionContext(activeTaskGrantCtx) ? activeTaskGrantCtx.id : "";
    if (!ctx || !targetId || revokeTaskGrantInFlight) return;
    revokeTaskGrantInFlight = true;
    const btn = document.getElementById("btnRevokeTaskGrant");
    if (btn) btn.disabled = true;
    try {
      const res = await deps.api("/api/admin/devices/" + encodeURIComponent(ctx.deviceId) + "/task-grant-revoke", {
        method: "POST",
        body: JSON.stringify({ id: targetId }),
      });
      if (!deps.isSameActionContext(ctx)) return;
      const hasGrantKey = Object.prototype.hasOwnProperty.call(res, "taskGrant");
      const normResGrant = hasGrantKey ? normalizeTaskGrant(res.taskGrant) : undefined;
      const curState = deps.getCurrentState();
      if (res?.revoked === false) {
        if (hasGrantKey && normResGrant === null && curState && (!curState.taskGrant || curState.taskGrant.id === targetId)) {
          recordRevokedTaskGrantId(deps.revokedTaskGrantIds, targetId);
          deps.renderState({ ...curState, taskGrant: null });
        }
        deps.showToast("撤销未确认生效（状态可能已变更），请刷新核对", true);
        return;
      }
      const replacementGrant = normResGrant && normResGrant.id !== targetId ? normResGrant : null;
      if (res?.revoked !== true && !(hasGrantKey && (normResGrant === null || replacementGrant))) {
        deps.showToast("撤销请求未能确认生效，请刷新核对", true);
        return;
      }
      recordRevokedTaskGrantId(deps.revokedTaskGrantIds, targetId);
      if (curState) {
        if (replacementGrant) {
          if (shouldApplyTaskGrant(curState.taskGrant, replacementGrant, deps.revokedTaskGrantIds)) {
            deps.renderState({ ...curState, taskGrant: replacementGrant });
          }
        } else if (!curState.taskGrant || curState.taskGrant.id === targetId) {
          deps.renderState({ ...curState, taskGrant: null });
        }
      }
      if (res.clientNotified === false || res.clientOnline === false) {
        deps.showToast("服务端已撤销临时授权（未确认本机客户端清理，可能离线）", true);
      } else {
        deps.showToast("已撤销任务级临时授权");
      }
    } catch (err) {
      if (!deps.isSameActionContext(ctx)) return;
      deps.showToast("撤销临时授权失败：" + err.message, true);
    } finally {
      if (deps.isSameActionContext(ctx)) {
        revokeTaskGrantInFlight = false;
        if (btn) btn.disabled = !deps.isDeviceReady() || !activeTaskGrantCtx;
      }
    }
  };

  const bindEvents = () => {
    document.getElementById("btnRevokeTaskGrant")?.addEventListener("click", revokeTaskGrant);
    document.getElementById("approvalList").addEventListener("click", (e) => {
      const btn = e.target.closest("button[data-ap-id]");
      if (!btn) return;
      if (btn.dataset.dec === "approve-task-grant") {
        submitApprovalDecision(btn.dataset.apId, {
          decision: "approve",
          taskGrant: true,
          tag: btn.dataset.tgTag || "",
          btn,
        });
        return;
      }
      submitApprovalDecision(btn.dataset.apId, { decision: btn.dataset.dec });
    });
    document.getElementById("approvalHistoryList")?.addEventListener("click", (e) => {
      const btn = e.target.closest("button[data-ap-id]");
      if (!btn || btn.dataset.dec === "approve-task-grant") return;
      submitApprovalDecision(btn.dataset.apId, { decision: btn.dataset.dec });
    });
  };

  return {
    buildApprovalNode: buildNode,
    renderTaskGrantBar,
    renderApprovalsSection,
    submitApprovalDecision,
    revokeTaskGrant,
    clearTaskGrantTimer,
    reset,
    bindEvents,
  };
}
