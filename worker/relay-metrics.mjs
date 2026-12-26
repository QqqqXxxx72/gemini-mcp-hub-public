// Fixed-size RAM-only integer metrics aggregator for RelayHub (never persisted, no timers, no identifiers).

const EXCLUSIONS = Object.freeze([
  "polling",
  "discovery",
  "approval_fetch",
  "grant_reuse",
  "bypass_mode",
  "readonly_mode",
  "elevated_or_unknown_risk",
  "batch_tools",
  "stopped_or_deleted",
]);

const TASK_LEVEL_UNAVAILABLE = Object.freeze({
  available: false,
  reason: "no_reliable_task_id",
});

const INITIAL_OUTCOMES = new Set(["pending", "executedOk", "executedError", "escalatedReceipt", "rejected", "error"]);
const FETCH_OUTCOMES = new Set([
  "stillPending",
  "inProgress",
  "completedOk",
  "completedError",
  "rejected",
  "expired",
  "invalid",
  "blocked",
]);
const DECISION_KINDS = new Set(["approved", "rejected", "systemRejected", "withdrawn", "expired"]);

export const METRICS_KV_KEY = "automation_metrics_v1";

const COUNTER_FIELDS = Object.freeze([
  "reqTotal",
  "reqInitial",
  "reqFetch",
  "reqGrant",
  "reqPoll",
  "reqDisc",
  "initPending",
  "initOk",
  "initErr",
  "initEsc",
  "initRej",
  "initFail",
  "modeAuto",
  "modeBypass",
  "modeRo",
  "modeOther",
  "batchInit",
  "batchPending",
  "batchOk",
  "batchErr",
  "batchEsc",
  "batchRej",
  "batchFail",
  "decApproved",
  "decGrant",
  "decRej",
  "decSysRej",
  "decWithdrawn",
  "decExpired",
  "fetchStillPending",
  "fetchInProgress",
  "fetchOk",
  "fetchErr",
  "fetchRej",
  "fetchExp",
  "fetchInvalid",
  "fetchBlocked",
  "grantOk",
  "grantErr",
  "grantRej",
  "pollOk",
  "pollErr",
  "discOk",
  "discErr",
  "sdIssued",
  "sdHeader",
  "sdValidated",
  "sdFirstUse",
  "lowOk",
  "lowErr",
  "lowEsc",
  "lowPending",
  "lowRej",
  "lowFail",
  "autoUnknown",
  "autoElevated",
  "autoBatch",
]);

function isNonNegSafeInt(v) {
  return typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
}

export function serializeAutomationMetrics(m) {
  if (!m || typeof m !== "object") return null;
  const out = { windowStartedAt: m.windowStartedAt };
  for (const k of COUNTER_FIELDS) out[k] = m[k];
  return out;
}

export function hydrateAutomationMetrics(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  if (typeof raw.windowStartedAt !== "number" || !Number.isSafeInteger(raw.windowStartedAt) || raw.windowStartedAt <= 0) {
    return null;
  }
  const out = { windowStartedAt: raw.windowStartedAt };
  for (const k of COUNTER_FIELDS) {
    if (!isNonNegSafeInt(raw[k])) return null;
    out[k] = raw[k];
  }
  if (
    out.reqTotal !== out.reqInitial + out.reqFetch + out.reqGrant + out.reqPoll + out.reqDisc ||
    out.reqInitial !== out.initPending + out.initOk + out.initErr + out.initEsc + out.initRej + out.initFail ||
    out.reqInitial !== out.modeAuto + out.modeBypass + out.modeRo + out.modeOther ||
    out.batchInit !== out.batchPending + out.batchOk + out.batchErr + out.batchEsc + out.batchRej + out.batchFail ||
    out.reqFetch !==
      out.fetchStillPending +
        out.fetchInProgress +
        out.fetchOk +
        out.fetchErr +
        out.fetchRej +
        out.fetchExp +
        out.fetchInvalid +
        out.fetchBlocked ||
    out.reqGrant !== out.grantOk + out.grantErr + out.grantRej ||
    out.reqPoll !== out.pollOk + out.pollErr ||
    out.reqDisc !== out.discOk + out.discErr ||
    out.decGrant > out.decApproved ||
    out.sdFirstUse > out.sdIssued ||
    out.sdFirstUse > out.sdValidated ||
    out.sdValidated > out.sdHeader ||
    out.sdHeader > out.reqDisc
  ) {
    return null;
  }
  return out;
}

export function createAutomationMetrics(now = Date.now()) {
  return {
    windowStartedAt: now,
    reqTotal: 0,
    reqInitial: 0,
    reqFetch: 0,
    reqGrant: 0,
    reqPoll: 0,
    reqDisc: 0,
    initPending: 0,
    initOk: 0,
    initErr: 0,
    initEsc: 0,
    initRej: 0,
    initFail: 0,
    modeAuto: 0,
    modeBypass: 0,
    modeRo: 0,
    modeOther: 0,
    batchInit: 0,
    batchPending: 0,
    batchOk: 0,
    batchErr: 0,
    batchEsc: 0,
    batchRej: 0,
    batchFail: 0,
    decApproved: 0,
    decGrant: 0,
    decRej: 0,
    decSysRej: 0,
    decWithdrawn: 0,
    decExpired: 0,
    fetchStillPending: 0,
    fetchInProgress: 0,
    fetchOk: 0,
    fetchErr: 0,
    fetchRej: 0,
    fetchExp: 0,
    fetchInvalid: 0,
    fetchBlocked: 0,
    grantOk: 0,
    grantErr: 0,
    grantRej: 0,
    pollOk: 0,
    pollErr: 0,
    discOk: 0,
    discErr: 0,
    sdIssued: 0,
    sdHeader: 0,
    sdValidated: 0,
    sdFirstUse: 0,
    lowOk: 0,
    lowErr: 0,
    lowEsc: 0,
    lowPending: 0,
    lowRej: 0,
    lowFail: 0,
    autoUnknown: 0,
    autoElevated: 0,
    autoBatch: 0,
  };
}

export function createMcpMetricCtx(name, args) {
  const hasApprovalId = Boolean(
    args && typeof args === "object" && (args.approval_id || (name === "hub_call" && args.arguments?.approval_id))
  );
  return {
    category:
      name === "job_status"
        ? "polling"
        : name === "hub_search"
          ? "discovery"
          : hasApprovalId
            ? "approvalFetch"
            : "initial",
    mode: "other",
    risk: "unknown",
    isBatch: name === "batch_tools",
    outcome: "",
  };
}

export function recordMcpDecision(m, ctx) {
  if (!m || !ctx) return;
  m.reqTotal++;
  if (ctx.category === "polling") {
    m.reqPoll++;
    if (ctx.outcome === "ok") m.pollOk++;
    else m.pollErr++;
    return;
  }
  if (ctx.category === "discovery") {
    m.reqDisc++;
    if (ctx.outcome === "ok") {
      m.discOk++;
      const sd = ctx.sessionDiscovery;
      if (sd?.hasHeader) {
        m.sdHeader++;
        if (sd.validated) {
          m.sdValidated++;
          if (sd.firstUse) m.sdFirstUse++;
        }
      }
    } else m.discErr++;
    return;
  }
  if (ctx.category === "approvalFetch") {
    m.reqFetch++;
    const o = FETCH_OUTCOMES.has(ctx.outcome) ? ctx.outcome : "blocked";
    if (o === "stillPending") m.fetchStillPending++;
    else if (o === "inProgress") m.fetchInProgress++;
    else if (o === "completedOk") m.fetchOk++;
    else if (o === "completedError") m.fetchErr++;
    else if (o === "rejected") m.fetchRej++;
    else if (o === "expired") m.fetchExp++;
    else if (o === "invalid") m.fetchInvalid++;
    else m.fetchBlocked++;
    return;
  }
  if (ctx.category === "grantReuse") {
    m.reqGrant++;
    if (ctx.outcome === "executedOk") m.grantOk++;
    else if (ctx.outcome === "executedError") m.grantErr++;
    else m.grantRej++;
    return;
  }

  m.reqInitial++;
  if (ctx.mode === "auto") m.modeAuto++;
  else if (ctx.mode === "bypass") m.modeBypass++;
  else if (ctx.mode === "readonly") m.modeRo++;
  else m.modeOther++;

  const o = INITIAL_OUTCOMES.has(ctx.outcome) ? ctx.outcome : "error";
  if (o === "pending") m.initPending++;
  else if (o === "executedOk") m.initOk++;
  else if (o === "executedError") m.initErr++;
  else if (o === "escalatedReceipt") m.initEsc++;
  else if (o === "rejected") m.initRej++;
  else m.initFail++;

  if (ctx.isBatch) {
    m.batchInit++;
    if (o === "pending") m.batchPending++;
    else if (o === "executedOk") m.batchOk++;
    else if (o === "executedError") m.batchErr++;
    else if (o === "escalatedReceipt") m.batchEsc++;
    else if (o === "rejected") m.batchRej++;
    else m.batchFail++;
  }

  if (ctx.mode === "auto") {
    if (ctx.isBatch) {
      m.autoBatch++;
    } else if (ctx.risk === "low") {
      if (o === "executedOk") m.lowOk++;
      else if (o === "executedError") m.lowErr++;
      else if (o === "escalatedReceipt") m.lowEsc++;
      else if (o === "pending") m.lowPending++;
      else if (o === "rejected") m.lowRej++;
      else m.lowFail++;
    } else if (ctx.risk === "elevated") {
      m.autoElevated++;
    } else {
      m.autoUnknown++;
    }
  }
}

export function recordApprovalDecision(m, kind, withTaskGrant = false) {
  if (!m || !DECISION_KINDS.has(kind)) return;
  if (kind === "approved") {
    m.decApproved++;
    if (withTaskGrant) m.decGrant++;
  } else if (kind === "rejected") {
    m.decRej++;
  } else if (kind === "systemRejected") {
    m.decSysRej++;
  } else if (kind === "withdrawn") {
    m.decWithdrawn++;
  } else {
    m.decExpired++;
  }
}

export function recordSessionIssued(m) {
  if (m) m.sdIssued++;
}

export function getAutomationMetricsSnapshot(m) {
  const lowDenom = m.lowOk + m.lowErr + m.lowEsc + m.lowPending + m.lowRej + m.lowFail;
  return {
    version: 1,
    windowScope: "do_sqlite_bounded",
    windowStartedAt: m.windowStartedAt,
    persisted: true,
    batchUnit: "top_level_mcp_call",
    exclusions: [...EXCLUSIONS],
    requests: {
      total: m.reqTotal,
      initial: m.reqInitial,
      approvalFetch: m.reqFetch,
      grantReuse: m.reqGrant,
      polling: m.reqPoll,
      discovery: m.reqDisc,
    },
    initial: {
      total: m.reqInitial,
      pending: m.initPending,
      executedOk: m.initOk,
      executedError: m.initErr,
      escalatedReceipt: m.initEsc,
      rejected: m.initRej,
      error: m.initFail,
      byMode: {
        auto: m.modeAuto,
        bypass: m.modeBypass,
        readonly: m.modeRo,
        other: m.modeOther,
      },
    },
    batch: {
      initial: m.batchInit,
      pending: m.batchPending,
      executedOk: m.batchOk,
      executedError: m.batchErr,
      escalatedReceipt: m.batchEsc,
      rejected: m.batchRej,
      error: m.batchFail,
    },
    approvalDecisions: {
      total: m.decApproved + m.decRej + m.decSysRej + m.decWithdrawn + m.decExpired,
      approved: m.decApproved,
      approvedWithTaskGrant: m.decGrant,
      rejected: m.decRej,
      systemRejected: m.decSysRej,
      withdrawn: m.decWithdrawn,
      expired: m.decExpired,
    },
    approvalFetch: {
      total: m.reqFetch,
      stillPending: m.fetchStillPending,
      inProgress: m.fetchInProgress,
      completedOk: m.fetchOk,
      completedError: m.fetchErr,
      rejected: m.fetchRej,
      expired: m.fetchExp,
      invalid: m.fetchInvalid,
      blocked: m.fetchBlocked,
    },
    grantReuse: {
      total: m.reqGrant,
      executedOk: m.grantOk,
      executedError: m.grantErr,
      rejected: m.grantRej,
    },
    polling: {
      total: m.reqPoll,
      ok: m.pollOk,
      error: m.pollErr,
    },
    discovery: {
      total: m.reqDisc,
      ok: m.discOk,
      error: m.discErr,
    },
    sessionDiscovery: {
      issued: m.sdIssued,
      header: m.sdHeader,
      validated: m.sdValidated,
      firstUse: m.sdFirstUse,
    },
    autoLowRisk: {
      denominator: lowDenom,
      succeeded: m.lowOk,
      failed: m.lowErr,
      escalatedReceipt: m.lowEsc,
      pending: m.lowPending,
      rejected: m.lowRej,
      error: m.lowFail,
      excludedUnknownRisk: m.autoUnknown,
      excludedElevatedRisk: m.autoElevated,
      excludedBatch: m.autoBatch,
      rate: lowDenom > 0 ? Number((m.lowOk / lowDenom).toFixed(4)) : null,
    },
    taskLevelMetrics: { ...TASK_LEVEL_UNAVAILABLE },
  };
}
