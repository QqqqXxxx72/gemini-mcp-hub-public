// Escalated background jobs lifecycle helpers for RelayHub (wait, settle, escalate, cancel).

import { randomToken } from "./crypto.mjs";
import { failRes, mcpText } from "./http-util.mjs";
import { capApprovalResultJson } from "./relay-audit.mjs";
import { UNVERIFIED_WRITE_TOOLS } from "./relay-batch.mjs";

export const DEFAULT_ESCALATE_MS = 38000;

export function notifyJobWaiters(hub, jobId, payload) {
  const set = hub._jobWaiters.get(jobId);
  if (!set || set.size === 0) return;
  hub._jobWaiters.delete(jobId);
  for (const resolve of set) {
    try {
      resolve(payload);
    } catch {}
  }
}

export async function waitForJobResult(hub, jobId, timeoutMs = 20000) {
  const cleanId = String(jobId || "").trim();
  if (!cleanId) {
    return { done: true, mcpResult: mcpText("Error: Missing job_id.", true) };
  }
  hub._ensureSchema();
  hub._reconcileStaleJobs();
  const rows = hub.sql.exec("SELECT status, result_json, tool_name, created_at FROM jobs WHERE id = ?", cleanId).toArray();
  if (!rows.length) {
    return { done: true, mcpResult: mcpText(`Error: Unknown job_id '${cleanId}'.`, true) };
  }
  const job = rows[0];
  if (job.status === "cancelled") {
    return { done: true, mcpResult: mcpText(`Error: Job '${cleanId}' was cancelled.`, true) };
  }
  if (job.status === "completed" || job.status === "error") {
    if (job.result_json) {
      try {
        return { done: true, mcpResult: hub._toMcpResult(JSON.parse(job.result_json)) };
      } catch {}
    }
    return {
      done: true,
      mcpResult: mcpText(`Error: Job '${cleanId}' finished in '${job.status}' without result.`, true),
    };
  }
  const waitMs = Math.max(200, Math.min(25000, Number(timeoutMs) || 20000));
  return await new Promise((resolve) => {
    let settled = false;
    let timer = null;
    const finish = (res) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      const set = hub._jobWaiters.get(cleanId);
      if (set) {
        set.delete(finish);
        if (set.size === 0) hub._jobWaiters.delete(cleanId);
      }
      resolve(res);
    };
    let set = hub._jobWaiters.get(cleanId);
    if (!set) {
      set = new Set();
      hub._jobWaiters.set(cleanId, set);
    }
    set.add(finish);
    timer = setTimeout(() => finish({ done: false }), waitMs);
  });
}

export function settleJobRow(hub, jobId, status, resultObj, knownJob = null) {
  hub._ensureSchema();
  const updatedAt = Date.now();
  const cur = hub.sql.exec(
    "UPDATE jobs SET status = ?, result_json = ?, updated_at = ? WHERE id = ? AND status = 'running'",
    status,
    status === "cancelled" ? JSON.stringify(resultObj) : capApprovalResultJson(resultObj),
    updatedAt,
    jobId
  );
  if ((cur?.rowsWritten || 0) === 0) {
    return null;
  }
  if (hub._activeJobCount > 0) hub._activeJobCount--;
  let item;
  if (knownJob) {
    item = {
      id: knownJob.id,
      tool_name: knownJob.tool_name,
      summary: knownJob.summary,
      status,
      created_at: knownJob.created_at,
      updated_at: updatedAt,
      timeout_ms: knownJob.timeout_ms,
    };
  } else {
    const rows = hub.sql
      .exec("SELECT id, tool_name, summary, status, created_at, updated_at, timeout_ms FROM jobs WHERE id = ?", jobId)
      .toArray();
    item = rows[0] || null;
  }
  if (item) {
    hub._broadcastUi(() => ({ type: "event", op: "job_upsert", item }));
  }
  notifyJobWaiters(hub, jobId, { done: true, status, mcpResult: hub._toMcpResult(resultObj) });
  return item;
}

export function finalizeEscalatedJob(hub, jobId, rpcId, status, resultObj, onComplete = null) {
  const item = settleJobRow(hub, jobId, status, resultObj);
  if (typeof onComplete === "function") {
    try {
      onComplete(resultObj, { late: !item });
    } catch {}
  }
  return item;
}

export function insertRunningJob(hub, { jobId, rpcId, toolName, summary, startedAt, maxTimeoutMs }) {
  hub._ensureSchema();
  const now = Date.now();
  hub.sql.exec(
    `INSERT INTO jobs (id, rpc_id, tool_name, summary, status, result_json, created_at, updated_at, timeout_ms)
     VALUES (?, ?, ?, ?, 'running', NULL, ?, ?, ?)`,
    jobId,
    rpcId,
    toolName,
    summary,
    startedAt,
    now,
    maxTimeoutMs
  );
  hub.sql.exec(
    "DELETE FROM jobs WHERE status != 'running' AND id NOT IN (SELECT id FROM jobs ORDER BY created_at DESC LIMIT 100)"
  );
  hub._activeJobCount = hub._activeJobCount >= 0 ? hub._activeJobCount + 1 : hub._getActiveJobCount();
  void hub._scheduleNextApprovalAlarm();
  const item = {
    id: jobId,
    tool_name: toolName,
    summary,
    status: "running",
    created_at: startedAt,
    updated_at: now,
    timeout_ms: maxTimeoutMs,
  };
  hub._broadcastUi(() => ({ type: "event", op: "job_upsert", item }));
  return now;
}

export function sendCancelToClient(hub, ws, rpcId) {
  const caps = Array.isArray(ws?.deserializeAttachment?.()?.caps) ? ws.deserializeAttachment().caps : [];
  if (caps.includes("cancel")) {
    hub._sendToClient(ws, { type: "tool_cancel", id: rpcId }).catch(() => {});
  }
}

export async function callClientOrEscalate(
  hub,
  toolName,
  args,
  { maxTimeoutMs = 45000, escalateMs = DEFAULT_ESCALATE_MS, summary = "", onComplete = null } = {}
) {
  const cleanEsc = Number(escalateMs);
  const effectiveEscalateMs =
    Number.isFinite(cleanEsc) && cleanEsc > 0 ? Math.max(500, Math.min(cleanEsc, 55000)) : DEFAULT_ESCALATE_MS;
  if (maxTimeoutMs <= effectiveEscalateMs) {
    const res = await hub._callToolWithReconnectRetry(toolName, args, maxTimeoutMs);
    if (typeof onComplete === "function") onComplete(res);
    return { escalated: false, res };
  }

  const stopState = hub._getAutomationStop();
  if (stopState.active) {
    throw new Error(hub._automationStopMessage());
  }
  const stopGuard = { expectedStopEpoch: stopState.epoch };
  const ws = await hub._requireReadyClientWs(
    Math.min(hub._clientReadyWaitMs || 3500, Math.max(1, Number(maxTimeoutMs) || 3500)),
    { pinExistingWs: toolName === "code_diagnostics" }
  );
  const prepared = hub._prepareToolDispatch(ws, toolName, args, stopGuard);
  if (!prepared.ok) {
    throw new Error(prepared.reason);
  }
  const beforeSend = hub._makeToolCallBeforeSend(ws, toolName, args, prepared, stopGuard);

  const rpcId = `rpc_${randomToken(8)}`;
  const jobId = `job_${randomToken(6)}`;
  const startedAt = Date.now();
  const jobSummary = String(summary || toolName).slice(0, 300);

  return await new Promise((resolve, reject) => {
    let outerSettled = false;
    const entry = {
      ws,
      escalated: false,
      jobId,
      toolName,
      args,
      onComplete,
      timer: null,
      escalateTimer: null,
      resolve: (resultObj) => {
        hub._clearRpcTimers(entry);
        if (!entry.escalated) {
          if (!outerSettled) {
            outerSettled = true;
            if (typeof onComplete === "function") {
              try {
                onComplete(resultObj);
              } catch {}
            }
            resolve({ escalated: false, res: resultObj });
          }
          return;
        }
        const finalStatus = resultObj?.ok ? "completed" : "error";
        finalizeEscalatedJob(hub, jobId, rpcId, finalStatus, resultObj, onComplete);
      },
      reject: (err) => {
        hub._clearRpcTimers(entry);
        if (UNVERIFIED_WRITE_TOOLS.has(toolName)) {
          hub._recordUnverifiedEditAudit(rpcId, toolName, args, err?.message || "Interrupted before completion");
        }
        if (!entry.escalated) {
          if (!outerSettled) {
            outerSettled = true;
            reject(err);
          }
          return;
        }
        const errPayload = { ok: false, text: `Error: ${err?.message || "Job failed"}` };
        finalizeEscalatedJob(hub, jobId, rpcId, "error", errPayload, null);
      },
    };

    entry.timer = setTimeout(() => {
      hub.pendingRpc.delete(rpcId);
      sendCancelToClient(hub, ws, rpcId);
      entry.reject(new Error(`RPC timeout after ${Math.round(maxTimeoutMs / 1000)}s`));
    }, maxTimeoutMs);

    entry.escalateTimer = setTimeout(() => {
      entry.escalateTimer = null;
      if (!hub.pendingRpc.has(rpcId) || outerSettled) return;
      entry.escalated = true;
      const now = insertRunningJob(hub, {
        jobId,
        rpcId,
        toolName,
        summary: jobSummary,
        startedAt,
        maxTimeoutMs,
      });
      outerSettled = true;
      resolve({ escalated: true, jobId, elapsedMs: now - startedAt });
    }, effectiveEscalateMs);

    hub.pendingRpc.set(rpcId, entry);
    hub._sendToClient(ws, { type: "tool_call", id: rpcId, name: toolName, args: prepared.args }, beforeSend).catch((err) => {
      hub._clearRpcTimers(entry);
      hub.pendingRpc.delete(rpcId);
      if (entry.escalated) {
        const errPayload = { ok: false, text: `Error: ${err?.message || "Job failed"}` };
        finalizeEscalatedJob(hub, jobId, rpcId, "error", errPayload, null);
        return;
      }
      if (!outerSettled) {
        outerSettled = true;
        reject(err);
      }
    });
  });
}

export function formatJobRunningResult(jobId, toolName, elapsedMs) {
  return mcpText(
    JSON.stringify(
      {
        status: "JOB_RUNNING",
        outcome: "awaiting_fetch",
        do_not_resubmit: true,
        job_id: jobId,
        tool: toolName,
        elapsed_ms: elapsedMs,
        message: `Operation exceeded ${Math.max(1, Math.round(elapsedMs / 1000))}s and was escalated to background job '${jobId}'. Do not resubmit; call job_status(action="get", job_id="${jobId}", wait_sec=20) to wait for and retrieve the result.`,
      },
      null,
      2
    )
  );
}

export async function cancelJobImpl(hub, jobId) {
  const cleanId = String(jobId || "").trim();
  if (!cleanId) return failRes(400, "Invalid job_id");
  hub._ensureSchema();
  hub._reconcileStaleJobs();
  const rows = hub.sql.exec("SELECT * FROM jobs WHERE id = ?", cleanId).toArray();
  if (!rows.length) return failRes(404, "Job not found");
  const job = rows[0];
  if (job.status !== "running") {
    return failRes(409, `Job is already ${job.status}`);
  }

  const cancelPayload = { ok: false, text: `Error: Job '${cleanId}' was cancelled.` };
  const item = settleJobRow(hub, cleanId, "cancelled", cancelPayload, job);
  if (!item) {
    const latest = hub.sql.exec("SELECT status FROM jobs WHERE id = ?", cleanId).toArray()[0];
    return failRes(409, `Job is already ${latest?.status || "finished"}`);
  }

  hub._cancelRuntimeForJob(job, `Job '${cleanId}' cancelled`);
  return { ok: true, status: "cancelled", job: item };
}

export async function handleJobStatusTool(hub, args, mCtx) {
  const action = String(args.action || (args.job_id ? "get" : "list")).trim();
  const setPoll = (ok, res) => {
    if (mCtx) mCtx.outcome = ok ? "ok" : "error";
    return res;
  };
  if (action === "list") {
    const items = hub._queryJobs();
    return setPoll(true, mcpText(JSON.stringify({ jobs: items }, null, 2)));
  }
  const jobId = String(args.job_id || "").trim();
  if (!jobId) {
    return setPoll(false, mcpText("Error: job_id is required for action 'get' or 'cancel'.", true));
  }
  if (action === "cancel") {
    const cRes = await cancelJobImpl(hub, jobId);
    if (!cRes.ok) {
      return setPoll(false, mcpText(`Error: ${cRes.error}`, true));
    }
    return setPoll(true, mcpText(JSON.stringify({ ok: true, job_id: jobId, status: "cancelled" }, null, 2)));
  }
  if (action === "get") {
    const waitSec = Math.max(0, Math.min(Number(args.wait_sec || 0) || 0, 25));
    const waited = await waitForJobResult(hub, jobId, waitSec > 0 ? waitSec * 1000 : 200);
    if (waited.done) {
      return setPoll(!waited.mcpResult?.isError, waited.mcpResult);
    }
    const rows = hub.sql.exec("SELECT id, tool_name, created_at FROM jobs WHERE id = ?", jobId).toArray();
    const elapsedMs = rows.length ? Date.now() - Number(rows[0].created_at || Date.now()) : 0;
    return setPoll(true, formatJobRunningResult(jobId, rows[0]?.tool_name || "job", elapsedMs));
  }
  return setPoll(false, mcpText(`Error: Unsupported job_status action '${action}'.`, true));
}
