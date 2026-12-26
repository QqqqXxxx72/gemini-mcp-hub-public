// Stateless automation metrics validation, formatting, and section rendering for Web Console.
import { isPlainObject } from "./console-state.js";

export const METRICS_LIMITS_TEXT_PERSISTED =
  "按设备定长计数持久化于 DO SQLite（跨休眠/重启/部署保留，清空/删除设备即清零）；不含轮询、检索、审批取回、授权复用、Bypass、ReadOnly、高/未知风险、批量及已停止/删除设备；无可靠任务 ID，不提供任务级指标。";

export const METRICS_LIMITS_TEXT_RAM =
  "仅统计当前 DO 实例内存（不持久化，休眠/重启/部署即清零）；不含轮询、检索、审批取回、授权复用、Bypass、ReadOnly、高/未知风险、批量及已停止/删除设备；无可靠任务 ID，不提供任务级指标。";

function isNonNegSafeInt(v) {
  return typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
}

export function normalizeAutomationMetrics(raw) {
  if (!isPlainObject(raw)) return null;
  if (raw.version !== 1) return null;
  const isPersistedScope = raw.windowScope === "do_sqlite_bounded" && raw.persisted === true;
  const isRamScope = raw.windowScope === "do_instance_ram" && raw.persisted === false;
  if (!isPersistedScope && !isRamScope) return null;
  if (typeof raw.windowStartedAt !== "number" || !Number.isSafeInteger(raw.windowStartedAt) || raw.windowStartedAt <= 0) {
    return null;
  }
  const low = raw.autoLowRisk;
  const dec = raw.approvalDecisions;
  const req = raw.requests;
  if (!isPlainObject(low) || !isPlainObject(dec) || !isPlainObject(req)) return null;
  const lowFields = [
    "denominator",
    "succeeded",
    "failed",
    "escalatedReceipt",
    "pending",
    "rejected",
    "error",
    "excludedUnknownRisk",
    "excludedElevatedRisk",
    "excludedBatch",
  ];
  for (const k of lowFields) {
    if (!isNonNegSafeInt(low[k])) return null;
  }
  const expectedLowDenom = low.succeeded + low.failed + low.escalatedReceipt + low.pending + low.rejected + low.error;
  if (low.denominator !== expectedLowDenom || low.succeeded > low.denominator) return null;
  if (low.denominator === 0) {
    if (low.rate !== null) return null;
  } else {
    const expectedRate = Number((low.succeeded / low.denominator).toFixed(4));
    if (typeof low.rate !== "number" || !Number.isFinite(low.rate) || low.rate !== expectedRate) return null;
  }

  const decFields = ["total", "approved", "approvedWithTaskGrant", "rejected", "systemRejected", "withdrawn", "expired"];
  for (const k of decFields) {
    if (!isNonNegSafeInt(dec[k])) return null;
  }
  if (dec.approvedWithTaskGrant > dec.approved) return null;
  if (dec.total !== dec.approved + dec.rejected + dec.systemRejected + dec.withdrawn + dec.expired) return null;

  const reqFields = ["total", "initial", "approvalFetch", "grantReuse", "polling", "discovery"];
  for (const k of reqFields) {
    if (!isNonNegSafeInt(req[k])) return null;
  }
  if (req.total !== req.initial + req.approvalFetch + req.grantReuse + req.polling + req.discovery) return null;

  const sdFields = ["issued", "header", "validated", "firstUse"];
  let sessionDiscovery = null;
  if (Object.prototype.hasOwnProperty.call(raw, "sessionDiscovery") && raw.sessionDiscovery !== undefined) {
    const sd = raw.sessionDiscovery;
    if (!isPlainObject(sd)) return null;
    const sdKeys = Reflect.ownKeys(sd);
    if (sdKeys.length !== sdFields.length || sdKeys.some((k) => typeof k !== "string" || !sdFields.includes(k))) {
      return null;
    }
    for (const k of sdFields) {
      if (!isNonNegSafeInt(sd[k])) return null;
    }
    if (sd.firstUse > sd.issued || sd.firstUse > sd.validated || sd.validated > sd.header || sd.header > req.discovery) {
      return null;
    }
    sessionDiscovery = {
      issued: sd.issued,
      header: sd.header,
      validated: sd.validated,
      firstUse: sd.firstUse,
    };
  }

  return {
    windowStartedAt: raw.windowStartedAt,
    persisted: raw.persisted,
    requests: {
      total: req.total,
      initial: req.initial,
      approvalFetch: req.approvalFetch,
      grantReuse: req.grantReuse,
      polling: req.polling,
      discovery: req.discovery,
    },
    approvalDecisions: {
      total: dec.total,
      approved: dec.approved,
      approvedWithTaskGrant: dec.approvedWithTaskGrant,
      rejected: dec.rejected,
      systemRejected: dec.systemRejected,
      withdrawn: dec.withdrawn,
      expired: dec.expired,
    },
    autoLowRisk: {
      denominator: low.denominator,
      succeeded: low.succeeded,
      failed: low.failed,
      escalatedReceipt: low.escalatedReceipt,
      pending: low.pending,
      rejected: low.rejected,
      error: low.error,
      excludedUnknownRisk: low.excludedUnknownRisk,
      excludedElevatedRisk: low.excludedElevatedRisk,
      excludedBatch: low.excludedBatch,
      rate: low.denominator > 0 ? (low.succeeded / low.denominator) : null,
    },
    sessionDiscovery,
  };
}

export function formatMetricsWindowStart(ts, persisted = true) {
  const label = persisted ? "DO 持久统计" : "DO 实例内存";
  try {
    return "窗口: " + label + " · 自 " + new Date(ts).toLocaleTimeString([], { hour12: false });
  } catch {
    return "窗口: " + label;
  }
}

export function renderAutomationMetrics(s, connState = "loading") {
  const badge = document.getElementById("metricsStatusBadge");
  const winEl = document.getElementById("metricsWindow");
  const rateEl = document.getElementById("metricsLowRiskRate");
  const fracEl = document.getElementById("metricsLowRiskFraction");
  const approvedEl = document.getElementById("metricsHumanApproved");
  const decNoteEl = document.getElementById("metricsHumanDecisionsNote");
  const exclEl = document.getElementById("metricsLowRiskExcluded");
  const reqNoteEl = document.getElementById("metricsRequestsNote");
  const metaNoteEl = document.getElementById("metricsMetaNote");
  const limitsEl = document.getElementById("metricsLimitsNote");
  if (!badge || !rateEl) return;
  if (limitsEl && !limitsEl.textContent) {
    limitsEl.textContent = METRICS_LIMITS_TEXT_PERSISTED;
  }

  const clearSlots = (badgeText, badgeCls, windowText) => {
    badge.textContent = badgeText;
    badge.className = "srv-badge" + (badgeCls ? (" " + badgeCls) : "");
    if (winEl) winEl.textContent = windowText;
    rateEl.textContent = "—";
    if (fracEl) fracEl.textContent = "分子/分母: —";
    if (approvedEl) approvedEl.textContent = "—";
    if (decNoteEl) decNoteEl.textContent = "含临时授权: — · 拒绝: —";
    if (exclEl) exclEl.textContent = "未知风险: — · 高风险: — · 批量: —";
    if (reqNoteEl) reqNoteEl.textContent = "请求分项: —";
    if (metaNoteEl) {
      metaNoteEl.textContent = "";
      metaNoteEl.classList.add("hidden");
    }
  };

  if (connState === "disconnected") {
    clearSlots("已断开", "error", "窗口: 连接断开（已清空过期指标）");
    return;
  }
  if (connState === "reconnecting") {
    clearSlots("等待快照", "", "窗口: 已重连，等待最新快照");
    return;
  }
  if (!s || connState === "loading") {
    clearSlots("等待快照", "", "窗口: —");
    return;
  }
  const hasField = Object.prototype.hasOwnProperty.call(s, "automationMetrics");
  if (!hasField || s.automationMetrics === null || s.automationMetrics === undefined) {
    clearSlots("未上报", "disabled", "窗口: 当前网关未上报指标（老版本或暂不可用）");
    return;
  }
  const m = normalizeAutomationMetrics(s.automationMetrics);
  if (!m) {
    clearSlots("校验失败", "error", "窗口: 指标格式无效，已忽略");
    return;
  }
  const low = m.autoLowRisk;
  const dec = m.approvalDecisions;
  const req = m.requests;
  const emptySample = low.denominator === 0;
  badge.textContent = emptySample ? "空样本" : "已同步";
  badge.className = "srv-badge" + (emptySample ? "" : " running");
  if (winEl) winEl.textContent = formatMetricsWindowStart(m.windowStartedAt, m.persisted);
  if (limitsEl) {
    const nextLimits = m.persisted ? METRICS_LIMITS_TEXT_PERSISTED : METRICS_LIMITS_TEXT_RAM;
    if (limitsEl.textContent !== nextLimits) limitsEl.textContent = nextLimits;
  }
  rateEl.textContent = emptySample ? "—" : ((low.rate * 100).toFixed(1) + "%");
  if (fracEl) {
    fracEl.textContent = emptySample
      ? "分子/分母: 0 / 0（空样本）"
      : ("分子/分母: " + low.succeeded + " / " + low.denominator);
  }
  if (approvedEl) approvedEl.textContent = String(dec.approved);
  if (decNoteEl) {
    decNoteEl.textContent =
      "含临时授权: " + dec.approvedWithTaskGrant +
      " · 拒绝: " + dec.rejected +
      " · 撤回: " + dec.withdrawn +
      " · 过期: " + dec.expired +
      " · 系统拒: " + dec.systemRejected;
  }
  if (exclEl) {
    exclEl.textContent =
      "未知风险: " + low.excludedUnknownRisk +
      " · 高风险: " + low.excludedElevatedRisk +
      " · 批量: " + low.excludedBatch;
  }
  if (reqNoteEl) {
    reqNoteEl.textContent =
      "请求: 首次 " + req.initial +
      " / 取回 " + req.approvalFetch +
      " / 授权复用 " + req.grantReuse +
      " / 轮询 " + req.polling +
      " / 检索 " + req.discovery;
  }
  if (metaNoteEl) {
    const metaParts = [];
    if (!emptySample) {
      metaParts.push(
        "低风险分项: 成功 " + low.succeeded +
        " / 失败 " + low.failed +
        " / 转审 " + low.escalatedReceipt +
        " / 待批 " + low.pending +
        " / 拒绝 " + low.rejected +
        " / 错误 " + low.error
      );
    }
    if (m.sessionDiscovery) {
      const sd = m.sessionDiscovery;
      metaParts.push(
        "检索会话汇总 · 签发 " + sd.issued +
        " / 携带会话头 " + sd.header +
        " / 确认有效 " + sd.validated +
        " / 首次检索 " + sd.firstUse +
        "（仅汇总次数，无法单独证明对话隔离或授权）"
      );
    }
    if (metaParts.length) {
      metaNoteEl.textContent = metaParts.join(" · ");
      metaNoteEl.classList.remove("hidden");
    } else {
      metaNoteEl.textContent = "";
      metaNoteEl.classList.add("hidden");
    }
  }
}
