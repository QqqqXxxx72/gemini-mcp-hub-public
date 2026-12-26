// Client/UI WebSocket message dispatch and disconnect cleanup helpers for RelayHub.

import { createDefaultDomainPolicy, sanitizeDomainPolicy } from "../shared/domain-policy.mjs";
import { redactSensitiveText } from "../shared/sensitive.mjs";
import { randomToken } from "./crypto.mjs";
import { revokeTaskGrant, syncLiveTaskGrantKeys } from "./relay-task-grant.mjs";

const REVOKE_PENDING = { clearPending: true };
const REVOKE_CONN = { clearPending: true, clearLiveKeys: true };
const dec = new TextDecoder();

async function decompressDeflateRaw(bytes) {
  const payload = bytes[0] === 0x01 ? bytes.subarray(1) : bytes;
  const ds = new DecompressionStream("deflate-raw");
  const writer = ds.writable.getWriter();
  await writer.write(payload);
  await writer.close();
  return await new Response(ds.readable).text();
}

export function applyHelloSchemas(hub, data) {
  let schemaChanged = false;
  if (Array.isArray(data.externalTools)) {
    hub._setKv("externalTools", hub._sanitizeExternalTools(data.externalTools));
    schemaChanged = true;
  }
  if (data.externalPolicies && typeof data.externalPolicies === "object") {
    const sanitizedPolicies = hub._sanitizeExternalPolicies(data.externalPolicies);
    syncLiveTaskGrantKeys(hub._tg, data.externalPolicies, sanitizedPolicies, hub._getActiveClientConnId());
    hub._setKv("externalPolicies", sanitizedPolicies);
    const hasTaskGrant = hub._tg.liveKeys.size > 0;
    if (hub._getKv("hasTaskGrantTools", false) !== hasTaskGrant) {
      hub._setKv("hasTaskGrantTools", hasTaskGrant);
    }
    schemaChanged = true;
  }
  if (Array.isArray(data.configuredServers)) {
    hub._setKv("configuredServers", hub._sanitizeConfiguredServers(data.configuredServers));
    schemaChanged = true;
  }
  if (schemaChanged) revokeTaskGrant(hub, "Schemas changed", REVOKE_PENDING);
  if (typeof data.toolsHash === "string" && data.toolsHash) {
    hub._setKv("toolsHash", data.toolsHash);
  }
  if (typeof data.policiesHash === "string" && data.policiesHash) {
    hub._setKv("policiesHash", data.policiesHash);
  }
}

async function handleHelloMessage(hub, ws, att, data) {
  const activeWs = hub._getClientSocket();
  if (activeWs && activeWs !== ws) return;
  const connId = hub._activateClientConnection(ws);
  const existing = hub._getKv("workspaces", null);
  if (existing === null && data.defaultWorkspace) {
    hub._setKv("workspaces", [
      {
        path: String(data.defaultWorkspace),
        enabled: true,
        readOnly: false,
        allowedWriteGlobs: [],
        forbiddenPaths: [],
      },
    ]);
    const nextVer = hub._getWorkspacesVersion() + 1;
    hub._invalidateMcpInstructions(nextVer);
  } else if (hub._getWorkspacesVersion() <= 0) {
    hub._invalidateMcpInstructions(1);
  }
  const storedName = hub._getKv("deviceName", "");
  const resolvedName = hub.pendingDeviceName || storedName;
  const extra = {};
  if (hub.pendingGatewayToken) {
    extra.gatewayToken = hub.pendingGatewayToken;
    hub.pendingGatewayToken = null;
  }
  if (resolvedName) {
    extra.deviceName = resolvedName;
    hub.pendingDeviceName = null;
  }
  if (data.defaultDomainPolicy && typeof data.defaultDomainPolicy === "object") {
    const cleanDef = sanitizeDomainPolicy(data.defaultDomainPolicy, createDefaultDomainPolicy());
    hub._setKv("defaultDomainPolicy", cleanDef);
    if (hub._getKv("domainPolicy", null) === null) {
      hub._setKv("domainPolicy", cleanDef);
    }
  }

  // P1-02: Never trust unverified mcpInstructions in hello; await versioned context_sync.
  const caps = Array.isArray(data.caps) ? data.caps : [];
  let needSchemas = false;
  if (data.v >= 2 && !Array.isArray(data.externalTools)) {
    if (Array.isArray(data.configuredServers)) {
      hub._setKv("configuredServers", hub._sanitizeConfiguredServers(data.configuredServers));
    }
    const cachedToolsHash = hub._getKv("toolsHash", "");
    const cachedPoliciesHash = hub._getKv("policiesHash", "");
    const needLiveGrantKeys = hub._getKv("hasTaskGrantTools", false) === true && hub._tg.liveKeys.size === 0;
    if (
      needLiveGrantKeys ||
      !data.toolsHash ||
      data.toolsHash !== cachedToolsHash ||
      !data.policiesHash ||
      data.policiesHash !== cachedPoliciesHash
    ) {
      needSchemas = true;
    }
  } else {
    applyHelloSchemas(hub, data);
    await hub._flushTgPersist();
  }

  ws.serializeAttachment({
    ...att,
    connId,
    host: data.host || "",
    os: data.os || "",
    caps,
    ready: !needSchemas,
    connectedAt: att.connectedAt || Date.now(),
  });

  hub._syncClientConfig(extra);
  if (needSchemas) {
    hub._sendToClient(ws, { type: "need_schemas" }).catch(() => {});
  } else {
    hub._notifyClientWaiters();
    hub._broadcastMeta();
  }
}

function handleToolResultMessage(hub, data) {
  if (!data.id) return;
  const resultObj = {
    ok: Boolean(data.ok),
    text: String(data.text ?? ""),
    content: Array.isArray(data.content) ? data.content : null,
    meta: data.meta || {},
  };
  const entry = hub.pendingRpc.get(data.id);
  if (entry) {
    hub._clearRpcTimers(entry);
    hub.pendingRpc.delete(data.id);
    entry.resolve(resultObj);
    return;
  }
  // Recovery after DO hibernation/eviction mid-approval or mid-job execution
  hub._ensureSchema();
  const orphanedJob = hub.sql
    .exec("SELECT id, rpc_id, tool_name, summary, status, created_at, timeout_ms FROM jobs WHERE rpc_id = ? LIMIT 1", data.id)
    .toArray();
  if (orphanedJob.length) {
    const j = orphanedJob[0];
    const recordJobAudit = (r, late = false) => {
      const prefix = late ? `[迟到结果 / LATE RESULT after ${j.status}] ` : "";
      if (j.tool_name === "run_command") {
        const meta = r?.meta || {};
        hub._insertCommandAudit({
          id: `cmd_${randomToken(6)}`,
          command: `${prefix}${j.summary}`,
          cwd: "",
          riskLevel: "safe",
          ok: Boolean(r?.ok),
          status: late ? "late_result" : "",
          exitCode: meta.exitCode ?? (r?.ok ? 0 : -1),
          stdout: meta.stdout ?? r?.text ?? "",
          stderr: meta.stderr ?? "",
          durationMs: meta.durationMs ?? (Date.now() - Number(j.created_at || Date.now())),
        });
      } else if (late && (r?.meta?.diff || r?.text)) {
        hub._insertDiffRow({
          tool: j.tool_name,
          filePath: r?.meta?.filePath || j.summary || j.tool_name,
          diffText: `${prefix}${r?.meta?.diff || String(r?.text || "").slice(0, 2000)}`,
          checkpointId: r?.meta?.checkpointId || "",
          batchId: r?.meta?.batchId || "",
          batchItems: Array.isArray(r?.meta?.files) ? r.meta.files : null,
        });
      } else {
        hub._recordDiffIfPresent(j.tool_name, {}, r);
      }
    };
    if (j.status === "running") {
      const finalStatus = resultObj.ok ? "completed" : "error";
      hub._finalizeEscalatedJob(j.id, j.rpc_id, finalStatus, resultObj, (r, info) =>
        recordJobAudit(r, Boolean(info?.late))
      );
    } else if (j.status === "error" || j.status === "cancelled") {
      recordJobAudit(resultObj, true);
    }
    return;
  }
  const orphaned = hub.sql
    .exec(
      "SELECT id, kind, command, args_json, risk_level, reason, matched_rules, status, created_at, started_at, cwd, timeout_sec, rpc_id FROM approvals WHERE rpc_id = ? LIMIT 1",
      data.id
    )
    .toArray();
  if (orphaned.length) {
    const ap = orphaned[0];
    if (ap.status === "executing") {
      const settled = hub._settleApprovalRow(ap, ap.id, data.id, "executed", resultObj);
      hub._recordApprovalAudit(ap, resultObj, !settled);
    } else if (ap.status === "error" || ap.status === "expired" || ap.status === "rejected") {
      hub._recordApprovalAudit(ap, resultObj, true);
    }
    return;
  }
  // Late tool_result for a cancelled batch_tools step (<batchRpcId>_<idx>): audit only, never mutate state.
  const stepMatch = String(data.id).match(/^(.+)_\d+$/);
  if (stepMatch) {
    const baseRpcId = stepMatch[1];
    const termJob = hub.sql
      .exec("SELECT id, tool_name, summary, status, created_at FROM jobs WHERE rpc_id = ? LIMIT 1", baseRpcId)
      .toArray()[0];
    if (termJob && (termJob.status === "error" || termJob.status === "cancelled")) {
      hub._insertDiffRow({
        tool: termJob.tool_name,
        filePath: resultObj?.meta?.filePath || termJob.summary || termJob.tool_name,
        diffText: `[迟到结果 / LATE RESULT after ${termJob.status}] ${resultObj?.meta?.diff || String(resultObj?.text || "").slice(0, 2000)}`,
        checkpointId: resultObj?.meta?.checkpointId || "",
      });
      return;
    }
    const termAp = hub.sql
      .exec("SELECT id, kind, command, args_json, risk_level, status, cwd FROM approvals WHERE rpc_id = ? LIMIT 1", baseRpcId)
      .toArray()[0];
    if (termAp && (termAp.status === "error" || termAp.status === "expired" || termAp.status === "rejected")) {
      hub._recordApprovalAudit(termAp, resultObj, true);
    }
  }
}

function handleToolCancelOutcomeMessage(hub, data) {
  if (!data.id) return;
  const resultObj = {
    ok: Boolean(data.ok),
    text: String(data.text ?? ""),
    content: Array.isArray(data.content) ? data.content : null,
    meta: data.meta || {},
  };
  const placeholder = hub._unverifiedAudits.get(data.id);
  if (placeholder) {
    hub._unverifiedAudits.delete(data.id);
    hub._ensureSchema();
    if (placeholder.diffId) {
      hub.sql.exec("DELETE FROM diffs WHERE id = ?", placeholder.diffId);
    }
    if (placeholder.cmdId) {
      hub.sql.exec("DELETE FROM commands WHERE id = ?", placeholder.cmdId);
    }
  }
  hub._recordDiffIfPresent(String(data.name || "edit_file"), {}, resultObj);
  if (placeholder) {
    hub._broadcastUi(() => ({
      type: "patch",
      commands: hub._queryCommands(true),
      diffs: hub._queryDiffs(),
    }));
  }
}

const CLIENT_MSG_HANDLERS = {
  ping: (_hub, ws) => {
    ws.send(JSON.stringify({ type: "pong", ts: Date.now() }));
  },
  hello: handleHelloMessage,
  context_sync(hub, ws, att, data) {
    const activeWs = hub._getClientSocket();
    if (!activeWs || activeWs !== ws) return;
    const connId = att.connId || "";
    const currentVer = hub._getWorkspacesVersion();
    if (
      !connId ||
      currentVer <= 0 ||
      typeof data.connId !== "string" ||
      data.connId !== connId ||
      Number(data.workspacesVersion) !== currentVer ||
      typeof data.mcpInstructions !== "string"
    ) {
      return;
    }
    const safeText = redactSensitiveText(data.mcpInstructions).slice(0, 12288);
    hub._setKv("activeClientConnId", connId);
    hub._setKv("mcpInstructions", safeText);
    hub._setKv("mcpInstructionsMeta", {
      workspacesVersion: currentVer,
      connId,
      synced: true,
      updatedAt: Date.now(),
    });
  },
  async schemas_sync(hub, ws, att, data) {
    const activeWs = hub._getClientSocket();
    if (activeWs && activeWs !== ws) return;
    applyHelloSchemas(hub, data);
    await hub._flushTgPersist();
    ws.serializeAttachment({ ...att, ready: true });
    hub._notifyClientWaiters();
    hub._broadcastMeta();
  },
  automation_stop_ack(hub, ws, att, data) {
    const activeWs = hub._getClientSocket();
    if (!activeWs || activeWs !== ws) return;
    const stopState = hub._getAutomationStop();
    if (!stopState.active) return;
    const activeConnId = String(att.connId || "");
    if (typeof data.connId === "string" && data.connId && activeConnId && data.connId !== activeConnId) {
      return;
    }
    if (Number(data.epoch) !== stopState.epoch) return;
    const abortedCount = Math.max(0, Math.min(10_000, Math.floor(Number(data.abortedCount || 0) || 0)));
    const nextStop = {
      ...stopState,
      rev: stopState.rev + 1,
      lastOutcome: {
        ...(stopState.lastOutcome || {}),
        targetConnId: activeConnId,
        clientConfirmedAt: Date.now(),
        clientConfirmedConnId: activeConnId,
        clientAbortedCount: abortedCount,
      },
    };
    hub._setKv("automationStop", nextStop);
    hub._broadcastUi(() => ({ type: "patch", automationStop: nextStop }));
  },
  tool_result: (hub, _ws, _att, data) => handleToolResultMessage(hub, data),
  tool_cancel_outcome: (hub, _ws, _att, data) => handleToolCancelOutcomeMessage(hub, data),
};

export async function handleWebSocketMessage(hub, ws, message) {
  let rawText;
  try {
    if (typeof message === "string") {
      rawText = message;
    } else {
      const bytes = message instanceof Uint8Array ? message : new Uint8Array(message);
      rawText = bytes[0] === 0x01 ? await decompressDeflateRaw(bytes) : dec.decode(bytes);
    }
  } catch {
    return;
  }

  let data;
  try {
    data = JSON.parse(rawText);
  } catch {
    return;
  }

  const att = ws.deserializeAttachment() || {};
  if (att.role === "client") {
    const handler = Object.prototype.hasOwnProperty.call(CLIENT_MSG_HANDLERS, data.type)
      ? CLIENT_MSG_HANDLERS[data.type]
      : null;
    if (handler) await handler(hub, ws, att, data);
    return;
  }

  if (att.role === "ui" && data.type === "ping") {
    ws.send(JSON.stringify({ type: "pong" }));
  }
}

export async function handleWebSocketClose(hub, ws) {
  const att = ws.deserializeAttachment() || {};
  if (att.role === "client") {
    hub._lastClientDisconnectAt = Date.now();
    hub._deleteEphemeralApprovalsByConn(att.connId);
    hub._abortSocketRpcs(ws, "Local client disconnected");
    // P1-B: Clear cached context when the active client disconnects (never disturb a newer replacement connection).
    const remainingActive = hub._getClientSocket();
    const storedActiveConnId = String(hub._getKv("activeClientConnId", "") || "");
    if (!remainingActive || (remainingActive === ws && (!att.connId || att.connId === storedActiveConnId))) {
      const currentVer = hub._getWorkspacesVersion();
      hub._setKv("activeClientConnId", "");
      hub._setKv("mcpInstructions", "");
      hub._setKv("mcpInstructionsMeta", {
        workspacesVersion: currentVer,
        connId: "",
        synced: false,
        updatedAt: Date.now(),
      });
      revokeTaskGrant(hub, "Client disconnected", REVOKE_CONN);
    } else if (att.connId && hub._tg.active?.connId === att.connId) {
      revokeTaskGrant(hub, "Client disconnected", REVOKE_CONN);
    }
    await hub._flushTgPersist();
    hub._notifyWaiters(hub._clientReadyWaiters);
    hub._broadcastMeta();
  }
}
