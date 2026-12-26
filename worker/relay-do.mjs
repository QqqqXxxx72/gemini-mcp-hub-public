// RelayHub Durable Object (SQLite + WebSocket Hibernation + Workers RPC):
// Manages per-device auth cache, workspaces, mode ('readonly'|'auto'|'bypass'), command approvals, diffs, and RPC relay.

import { DurableObject } from "cloudflare:workers";
import { DEFAULT_GATEWAY_MODE, isMutatingFileToolCall, isUnsafeBrowserCode } from "../shared/operation-policy.mjs";
import { CATALOG_TOOLS_SCHEMA, builtinSchemas, isSchemaMode, TOOLS_SCHEMA } from "../shared/protocol.mjs";
import { assessCommandRisk } from "../shared/risk.mjs";
import { containsSensitiveCredential, redactSensitiveText } from "../shared/sensitive.mjs";
import { createDefaultDomainPolicy, sanitizeDomainPolicy } from "../shared/domain-policy.mjs";
import {
  clampCommandTimeoutSec,
  clampDiagnosticsTimeoutSec,
  getEditVerifyApprovalTimeoutSec,
  getEditVerifyRpcTimeoutMs,
} from "../shared/timeouts.mjs";
import { sanitizeWorkspaces } from "../shared/workspace-policy.mjs";
import { openDoPayload, randomToken, sealDoPayload, sha256Base64Url, timingSafeEqualBytes } from "./crypto.mjs";
import { failRes, mcpText, safeDecodeSeg } from "./http-util.mjs";
import {
  APPROVAL_TTL_MS,
  EphemeralApprovalStore,
  MAX_REVIEW_COMMAND_CHARS,
  MAX_REVIEW_PATH_CHARS,
  assertReviewableText,
  buildBatchDisplaySteps,
  buildBatchPreviewCommand,
  buildEditVerifyDisplay,
  canonicalJson,
  cloneJsonValue,
  formatApprovalForUi,
  getApprovalExecutionTimeoutMs,
  sanitizeExternalArgsForDisplay,
} from "./relay-approval.mjs";
import {
  ensureRelaySchema,
  queryApprovalsSql,
  queryCommandsSql,
  queryDiffsSql,
  queryJobsSql,
  reconcileStaleApprovalsSql,
  reconcileStaleJobsSql,
  summarizeCommand,
} from "./relay-audit.mjs";
import {
  UNVERIFIED_WRITE_TOOLS,
  normalizeAndPlanBatch,
  runBatchToolsExecution,
  runBatchWithEscalation,
} from "./relay-batch.mjs";
import {
  checkExistingApproval,
  decideApprovalImpl,
  enqueuePendingApproval,
  expirePendingApprovalRow,
  notifyApprovalWaiters,
  recordApprovalAudit,
  rejectPendingApprovalRow,
  settleApprovalRow,
  verifyApprovalPayloadBinding,
  waitForApprovalResultImpl,
} from "./relay-approvals-exec.mjs";
import {
  BUILTIN_TOOL_NAMES,
  deleteExternalServerImpl,
  executeExternalTool,
  fallbackOriginalName,
  getEffectiveExternalPolicy,
  getExternalServerListState,
  getExternalToolListState,
  handleHubCallTool,
  handleHubSearchTool,
  reloadExternalServerImpl,
  sanitizeConfiguredServers,
  sanitizeExternalPolicies,
  sanitizeExternalTools,
  setExternalServerModeImpl,
  setExternalToolModeImpl,
  upsertExternalServerImpl,
} from "./relay-external.mjs";
import {
  DEFAULT_ESCALATE_MS,
  callClientOrEscalate,
  cancelJobImpl,
  finalizeEscalatedJob,
  formatJobRunningResult,
  handleJobStatusTool,
  insertRunningJob,
  notifyJobWaiters,
  sendCancelToClient,
  settleJobRow,
  waitForJobResult,
} from "./relay-jobs.mjs";
import {
  applyHelloSchemas,
  handleWebSocketClose,
  handleWebSocketMessage,
} from "./relay-ws-protocol.mjs";
import {
  TG_STATE_KV_KEY,
  checkActiveTaskGrantBeforeSend,
  clearObserveOnlySessions,
  createTaskGrantState,
  endTaskSession,
  exportTaskGrantConnSecretState,
  exportTaskGrantPublicState,
  getEarliestTaskGrantExpiry,
  getPublicTaskGrant,
  hydrateTaskGrantState,
  isProjectTaskName,
  issueTaskSession,
  parseProjectTaskArgs,
  parseProjectTestResult,
  projectApprovalsForUi,
  reconcileExpiredTaskGrants,
  revokeTaskGrant,
} from "./relay-task-grant.mjs";
import {
  METRICS_KV_KEY,
  createAutomationMetrics,
  createMcpMetricCtx,
  getAutomationMetricsSnapshot,
  hydrateAutomationMetrics,
  recordMcpDecision,
  recordSessionIssued,
  serializeAutomationMetrics,
} from "./relay-metrics.mjs";

const BUILTIN_READONLY_NAMES = new Set([
  ...TOOLS_SCHEMA.filter((t) => t.annotations?.readOnlyHint).map((t) => t.name),
  ...CATALOG_TOOLS_SCHEMA.filter((t) => t.annotations?.readOnlyHint).map((t) => t.name),
]);
const SERVER_ID_RE = /^[a-zA-Z0-9_-]{1,48}$/;
const WS_FRAME_MAX_BYTES = 900 * 1024;
const WS_COMPRESS_THRESHOLD = 4096;
const MAX_INFLIGHT_RPC = 32;

const enc = new TextEncoder();
const getReg = (env) => env.REGISTRY_HUB.get(env.REGISTRY_HUB.idFromName("global"));
const REVOKE_PENDING = { clearPending: true };
const REVOKE_CONN = { clearPending: true, clearLiveKeys: true };
const REVOKE_STOP = { cancelRpc: false, clearPending: true, clearSessions: true };
const REVOKE_ALL_SILENT = { cancelRpc: false, broadcast: false, clearPending: true, clearSessions: true, clearLiveKeys: true };
const reasonSecErr = (t) => mcpText(`Error: ${t} reason 包含明文敏感凭据，已拒绝执行。请改用安全引用。`, true);

function b64UrlToBytes(str) {
  const b64 = str.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((str.length + 3) % 4);
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function compressDeflateRaw(str) {
  const raw = enc.encode(str);
  const cs = new CompressionStream("deflate-raw");
  const writer = cs.writable.getWriter();
  await writer.write(raw);
  await writer.close();
  const ab = await new Response(cs.readable).arrayBuffer();
  const compressed = new Uint8Array(ab);
  const framed = new Uint8Array(1 + compressed.length);
  framed[0] = 0x01;
  framed.set(compressed, 1);
  return framed;
}

export class RelayHub extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.pendingRpc = new Map();
    this._activeBatchRuns = new Map();
    this.pendingGatewayToken = null;
    this.pendingDeviceName = null;
    this._schemaReady = false;
    this._kvLoaded = false;
    this._kvCache = new Map();
    this._toolsLists = new Map();
    this._approvalWaiters = new Map();
    this._jobWaiters = new Map();
    this._extRingBuffer = [];
    this._extRingPendingFlush = 0;
    this._cmdInsertCount = 0;
    this._diffInsertCount = 0;
    this._activeApprovalCount = -1;
    this._activeJobCount = -1;
    this._authMeta = null;
    this._deleted = false;
    this._clientReadyWaiters = [];
    this._clientOnlineWaiters = [];
    this._clientReadyWaitMs = 3500;
    this._lastClientDisconnectAt = 0;
    this._mcpFailBuckets = new Map();
    this._uiDeviceId = "";
    this._unverifiedAudits = new Map();
    this._hydrated = false;
    this._hydratePromise = null;
    this._metricsLoaded = false;
    this._tgWriteSeq = 0;
    this._tgPersistPromise = Promise.resolve();
    this._ephemeralApprovals = new EphemeralApprovalStore({
      onDelete: (id) => this._deleteEphemeralApprovalRowSql(id),
      onClear: () => this._clearEphemeralApprovalsSql(),
    });
    this._tg = createTaskGrantState();
    this._metrics = createAutomationMetrics();
    if (typeof ctx.setWebSocketAutoResponse === "function" && typeof WebSocketRequestResponsePair !== "undefined") {
      ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair("ping", "pong"));
    }
    if (typeof ctx.blockConcurrencyWhile === "function") {
      ctx.blockConcurrencyWhile(() => this._ensureStateHydrated());
    }
  }

  _getEphemeralSecret() {
    const raw = this.env?.SESSION_SECRET;
    return typeof raw === "string" && raw.trim() ? raw : "";
  }

  _getActiveClientConnId() {
    return String(this._getClientSocket()?.deserializeAttachment?.()?.connId || "");
  }

  _ephemeralAad(id, connId, expiresAt) {
    return `eph:${this._getDeviceId() || "_"}:${id}:${connId || ""}:${expiresAt}`;
  }

  _tgConnAad(connId) {
    return `tg:${this._getDeviceId() || "_"}:${connId}`;
  }

  _ensureMetricsLoaded() {
    if (this._metricsLoaded) return;
    if (!this._schemaReady) {
      const hasKv = this.sql.exec("SELECT name FROM sqlite_master WHERE type='table' AND name='kv'").toArray().length > 0;
      if (!hasKv) return;
    }
    this._ensureKvLoaded();
    if (this._deleted) {
      this._metricsLoaded = true;
      return;
    }
    const saved = this._getKv(METRICS_KV_KEY, null);
    const hydrated = saved ? hydrateAutomationMetrics(saved) : null;
    if (hydrated) {
      this._metrics = hydrated;
    } else {
      this._metrics = createAutomationMetrics();
      this._persistMetrics(this._metrics);
    }
    this._metricsLoaded = true;
  }

  _persistMetrics(metricsRef = this._metrics) {
    if (this._deleted || !metricsRef || this._metrics !== metricsRef) return;
    if (!this._schemaReady) {
      const hasKv = this.sql.exec("SELECT name FROM sqlite_master WHERE type='table' AND name='kv'").toArray().length > 0;
      if (!hasKv) return;
    }
    const ser = serializeAutomationMetrics(metricsRef);
    if (!ser) return;
    try {
      this._setKv(METRICS_KV_KEY, ser);
    } catch {}
  }

  _deleteEphemeralApprovalRowSql(id) {
    if (!this._schemaReady || this._deleted) return;
    try {
      this.sql.exec("DELETE FROM ephemeral_approvals WHERE id = ?", String(id));
    } catch {}
  }

  _clearEphemeralApprovalsSql() {
    try {
      if (!this._schemaReady) {
        const hasEphTable =
          this.sql.exec("SELECT name FROM sqlite_master WHERE type='table' AND name='ephemeral_approvals'").toArray().length > 0;
        if (!hasEphTable) return;
      }
      this.sql.exec("DELETE FROM ephemeral_approvals");
    } catch {}
  }

  _deleteEphemeralApprovalsByConn(connId) {
    const target = String(connId || "");
    if (!target) return;
    this._ephemeralApprovals.deleteByConnId(target);
    if (this._schemaReady && !this._deleted) {
      try {
        this.sql.exec("DELETE FROM ephemeral_approvals WHERE conn_id = ?", target);
      } catch {}
    }
  }

  async _persistEphemeralApproval(id, { kind, connId, payloadJson, reviewSnapshotJson, expiresAt, byteSize }) {
    const secret = this._getEphemeralSecret();
    if (!secret || this._deleted) return false;
    this._ensureSchema();
    const sealed = await sealDoPayload(
      secret,
      "gmh-ephemeral-approval-v1",
      this._ephemeralAad(id, connId, expiresAt),
      JSON.stringify({ payloadJson, reviewSnapshotJson })
    );
    if (!sealed) return false;
    this.sql.exec(
      `INSERT OR REPLACE INTO ephemeral_approvals (id, kind, conn_id, sealed_blob, expires_at, byte_size)
       VALUES (?, ?, ?, ?, ?, ?)`,
      String(id),
      String(kind || "command"),
      String(connId || ""),
      sealed,
      Number(expiresAt),
      Number(byteSize || 0)
    );
    return true;
  }

  _scheduleTgPersist({ syncClearConn = false } = {}) {
    if (this._deleted) return;
    if (!this._schemaReady) {
      const hasKv = this.sql.exec("SELECT name FROM sqlite_master WHERE type='table' AND name='kv'").toArray().length > 0;
      if (!hasKv) return;
    }
    const mySeq = ++this._tgWriteSeq;
    const pubState = exportTaskGrantPublicState(this._tg);
    const connId = this._getActiveClientConnId();
    const secret = this._getEphemeralSecret();
    const connSecretObj = connId && secret ? exportTaskGrantConnSecretState(this._tg, connId) : null;
    if (syncClearConn || !connSecretObj) {
      try {
        this._setKv(TG_STATE_KV_KEY, { ...pubState, connId: "", connSealed: null });
      } catch {}
      return;
    }
    const prevSaved = this._getKv(TG_STATE_KV_KEY, null);
    const carryConnId = prevSaved && typeof prevSaved === "object" && prevSaved.connId === connId ? prevSaved.connId : "";
    const carrySealed = carryConnId && typeof prevSaved?.connSealed === "string" ? prevSaved.connSealed : null;
    try {
      this._setKv(TG_STATE_KV_KEY, { ...pubState, connId: carryConnId, connSealed: carrySealed });
    } catch {}
    const payloadStr = JSON.stringify(connSecretObj);
    const p = this._tgPersistPromise
      .catch(() => {})
      .then(async () => {
        if (this._deleted || this._tgWriteSeq !== mySeq) return;
        const sealed = await sealDoPayload(secret, "gmh-task-grant-v1", this._tgConnAad(connId), payloadStr);
        if (!sealed || this._deleted || this._tgWriteSeq !== mySeq || this._getActiveClientConnId() !== connId) return;
        try {
          this._setKv(TG_STATE_KV_KEY, { ...exportTaskGrantPublicState(this._tg), connId, connSealed: sealed });
        } catch {}
      });
    this._tgPersistPromise = p;
    this.ctx.waitUntil?.(p);
  }

  async _flushTgPersist() {
    try {
      await this._tgPersistPromise;
    } catch {}
  }

  async _ensureStateHydrated() {
    if (this._hydrated || this._deleted) return;
    if (this._hydratePromise) return this._hydratePromise;
    const p = (async () => {
      try {
        const hasKv =
          this._schemaReady ||
          this.sql.exec("SELECT name FROM sqlite_master WHERE type='table' AND name='kv'").toArray().length > 0;
        if (!hasKv) {
          this._hydrated = true;
          return;
        }
        this._ensureKvLoaded();
        if (this._deleted) {
          this._hydrated = true;
          return;
        }
        this._ensureMetricsLoaded();
        const now = Date.now();
        const liveConnId = this._getActiveClientConnId();
        const secret = this._getEphemeralSecret();

        const hasEphTbl =
          this.sql.exec("SELECT name FROM sqlite_master WHERE type='table' AND name='ephemeral_approvals'").toArray().length > 0;
        if (hasEphTbl) {
          const rows = this.sql
            .exec("SELECT id, kind, conn_id, sealed_blob, expires_at, byte_size FROM ephemeral_approvals")
            .toArray();
          for (const row of rows) {
            const exp = Number(row.expires_at || 0);
            const rowConn = String(row.conn_id || "");
            if (!secret || now > exp || (rowConn && rowConn !== liveConnId)) {
              this._deleteEphemeralApprovalRowSql(row.id);
              continue;
            }
            const opened = await openDoPayload(
              secret,
              "gmh-ephemeral-approval-v1",
              this._ephemeralAad(row.id, rowConn, exp),
              row.sealed_blob
            );
            let parsed = null;
            if (opened) {
              try {
                parsed = JSON.parse(opened);
              } catch {
                parsed = null;
              }
            }
            if (!parsed || typeof parsed.payloadJson !== "string" || typeof parsed.reviewSnapshotJson !== "string") {
              this._deleteEphemeralApprovalRowSql(row.id);
              continue;
            }
            const putRes = this._ephemeralApprovals.put(
              row.id,
              {
                kind: row.kind,
                connId: rowConn,
                payloadJson: parsed.payloadJson,
                reviewSnapshotJson: parsed.reviewSnapshotJson,
                expiresAt: exp,
                byteSize: Number(row.byte_size || 0),
              },
              now
            );
            if (!putRes.ok) {
              this._deleteEphemeralApprovalRowSql(row.id);
            }
          }
        }

        const savedTg = this._getKv(TG_STATE_KV_KEY, null);
        if (savedTg && typeof savedTg === "object") {
          let unsealedConn = null;
          let decryptFailed = false;
          if (savedTg.connId && savedTg.connId === liveConnId && typeof savedTg.connSealed === "string" && savedTg.connSealed) {
            if (!secret) {
              decryptFailed = true;
            } else {
              const openedTg = await openDoPayload(
                secret,
                "gmh-task-grant-v1",
                this._tgConnAad(liveConnId),
                savedTg.connSealed
              );
              if (openedTg) {
                try {
                  unsealedConn = JSON.parse(openedTg);
                } catch {
                  decryptFailed = true;
                }
              } else {
                decryptFailed = true;
              }
            }
          }
          const { changed } = hydrateTaskGrantState(this, savedTg, unsealedConn, liveConnId, now);
          if (changed || decryptFailed) {
            const syncClearConn = decryptFailed || !liveConnId || savedTg.connId !== liveConnId;
            this._scheduleTgPersist({ syncClearConn });
            if (!syncClearConn) await this._flushTgPersist();
          }
        }
        this._hydrated = true;
      } finally {
        this._hydratePromise = null;
      }
    })();
    this._hydratePromise = p;
    return p;
  }

  _ensureSchema() {
    if (this._schemaReady) return;
    ensureRelaySchema(this.sql);
    this._schemaReady = true;
  }

  _ensureKvLoaded() {
    this._ensureSchema();
    if (this._kvLoaded) return;
    const rows = this.sql.exec("SELECT key, value FROM kv").toArray();
    this._kvCache.clear();
    for (const r of rows) {
      try {
        this._kvCache.set(r.key, JSON.parse(r.value));
      } catch {}
    }
    const authMeta = this._kvCache.get("auth_meta") || null;
    if (authMeta && typeof authMeta === "object") {
      this._authMeta = authMeta;
      if (authMeta.deleted) this._deleted = true;
    }
    this._kvLoaded = true;
  }

  _getKv(key, fallback) {
    this._ensureKvLoaded();
    return this._kvCache.has(key) ? this._kvCache.get(key) : fallback;
  }

  _setKv(key, val) {
    this._ensureKvLoaded();
    this._kvCache.set(key, val);
    this.sql.exec(
      "INSERT INTO kv (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
      key,
      JSON.stringify(val)
    );
    if (
      key === "externalTools" ||
      key === "externalPolicies" ||
      key === "externalToolModes" ||
      key === "externalServerModes" ||
      key === "schemaMode"
    ) {
      this._toolsLists.clear();
    }
    if (key === "auth_meta") {
      this._authMeta = val && typeof val === "object" ? val : null;
      this._deleted = Boolean(this._authMeta?.deleted);
    }
  }

  _getActiveApprovalCount() {
    if (this._activeApprovalCount >= 0) return this._activeApprovalCount;
    this._ensureSchema();
    const row = this.sql
      .exec("SELECT COUNT(*) AS cnt FROM approvals WHERE status IN ('pending', 'executing')")
      .toArray()[0];
    this._activeApprovalCount = Number(row?.cnt || 0);
    return this._activeApprovalCount;
  }

  _getActiveJobCount() {
    if (this._activeJobCount >= 0) return this._activeJobCount;
    this._ensureSchema();
    const row = this.sql.exec("SELECT COUNT(*) AS cnt FROM jobs WHERE status = 'running'").toArray()[0];
    this._activeJobCount = Number(row?.cnt || 0);
    return this._activeJobCount;
  }

  _getApprovalExecutionTimeoutMs(row) {
    return getApprovalExecutionTimeoutMs(row, (t) =>
      !BUILTIN_TOOL_NAMES.has(t) ? this._getEffectiveExternalPolicy(t) : null
    );
  }

  async _scheduleNextApprovalAlarm() {
    const hasAp = this._getActiveApprovalCount() > 0;
    const hasJobs = this._getActiveJobCount() > 0;
    const hasEph = Number.isFinite(this._ephemeralApprovals.getEarliestExpiry());
    const hasTg = Number.isFinite(getEarliestTaskGrantExpiry(this._tg));
    if (!hasAp && !hasJobs && !hasEph && !hasTg) return;
    let minDeadline = Infinity;
    if (hasAp) {
      const idxRow = this.sql
        .exec(
          `SELECT MIN(deadline_at) AS min_dl
           FROM approvals
           WHERE status IN ('pending', 'executing') AND deadline_at IS NOT NULL`
        )
        .toArray()[0];
      if (idxRow && Number.isFinite(Number(idxRow.min_dl)) && idxRow.min_dl !== null) {
        minDeadline = Math.min(minDeadline, Number(idxRow.min_dl));
      }
      // Fallback ONLY for legacy rows lacking indexed deadline_at (zero args_json haul for v2 rows).
      const legacyPending = this.sql
        .exec(
          `SELECT id, created_at, args_json
           FROM approvals
           WHERE status = 'pending' AND deadline_at IS NULL`
        )
        .toArray();
      for (const r of legacyPending) {
        let dl = Number(r.created_at) + 86400000;
        if (r.args_json) {
          try {
            const parsed = JSON.parse(r.args_json);
            if (parsed && Number.isFinite(Number(parsed.expiresAt))) {
              dl = Math.min(dl, Number(parsed.expiresAt));
            }
          } catch {}
        }
        if (dl < minDeadline) minDeadline = dl;
      }
      const legacyExec = this.sql
        .exec(
          `SELECT id, kind, created_at, started_at, timeout_sec,
                  CASE WHEN kind = 'batch_tools' THEN args_json ELSE '' END AS args_json
           FROM approvals
           WHERE status = 'executing' AND deadline_at IS NULL`
        )
        .toArray();
      for (const r of legacyExec) {
        const dl = Number(r.started_at || r.created_at) + this._getApprovalExecutionTimeoutMs(r);
        if (dl < minDeadline) minDeadline = dl;
      }
      if (!Number.isFinite(minDeadline)) {
        const cntRow = this.sql
          .exec("SELECT COUNT(*) AS cnt FROM approvals WHERE status IN ('pending', 'executing')")
          .toArray()[0];
        this._activeApprovalCount = Number(cntRow?.cnt || 0);
      }
    }
    if (hasJobs) {
      const jobMin = this.sql
        .exec(
          `SELECT MIN(created_at + MAX(30000, COALESCE(timeout_ms, 90000)) + 15000) AS min_dl
           FROM jobs WHERE status = 'running'`
        )
        .toArray()[0];
      if (!jobMin || jobMin.min_dl === null || jobMin.min_dl === undefined) {
        this._activeJobCount = 0;
      } else if (Number.isFinite(Number(jobMin.min_dl))) {
        minDeadline = Math.min(minDeadline, Number(jobMin.min_dl));
      }
    }
    if (this._schemaReady && !this._deleted) {
      try {
        const ephMin = this.sql.exec("SELECT MIN(expires_at) AS min_dl FROM ephemeral_approvals").toArray()[0];
        if (ephMin && ephMin.min_dl !== null && ephMin.min_dl !== undefined && Number.isFinite(Number(ephMin.min_dl))) {
          minDeadline = Math.min(minDeadline, Number(ephMin.min_dl));
        }
      } catch {}
    }
    const ephMemMin = this._ephemeralApprovals.getEarliestExpiry();
    if (Number.isFinite(ephMemMin)) {
      minDeadline = Math.min(minDeadline, ephMemMin);
    }
    const tgMin = getEarliestTaskGrantExpiry(this._tg);
    if (Number.isFinite(tgMin)) {
      minDeadline = Math.min(minDeadline, tgMin);
    }
    if (Number.isFinite(minDeadline)) {
      try {
        await this.ctx.storage.setAlarm(Math.max(Date.now() + 1000, minDeadline));
      } catch {}
    }
  }

  _cancelRpcAndBatch(rpcId, toolName, fallbackArgs, reason, alwaysAuditWrite = false) {
    const batchCancel = rpcId ? this._activeBatchRuns?.get(rpcId) : null;
    if (typeof batchCancel === "function") {
      try {
        batchCancel(reason);
      } catch {}
    }
    const entry = rpcId ? this.pendingRpc.get(rpcId) : null;
    const entryArgs = entry?.args || null;
    if (entry) {
      this._clearRpcTimers(entry);
      this.pendingRpc.delete(rpcId);
      this._sendCancelToClient(entry.ws, rpcId);
      entry.reject?.(new Error(reason));
    }
    if (alwaysAuditWrite && toolName && UNVERIFIED_WRITE_TOOLS.has(toolName)) {
      this._recordUnverifiedEditAudit(rpcId, toolName, entryArgs || fallbackArgs || {}, reason);
    }
  }

  _cancelRuntimeForJob(job, reason) {
    if (!job) return;
    this._cancelRpcAndBatch(job.rpc_id, job.tool_name, { summary: job.summary }, reason, true);
  }

  _cancelRuntimeForApproval(ap, reason) {
    if (!ap) return;
    let toolName = "";
    let fallbackArgs = {};
    if (ap.kind === "edit_verify") {
      try {
        const spec = JSON.parse(ap.args_json || "{}");
        toolName = spec.name || "edit_file";
        fallbackArgs = spec.args || {};
      } catch {
        toolName = "edit_file";
      }
    } else if (ap.kind === "delete_file") {
      toolName = "delete_file";
      try {
        fallbackArgs = JSON.parse(ap.args_json || "{}");
      } catch {}
    }
    this._cancelRpcAndBatch(ap.rpc_id, toolName, fallbackArgs, reason, Boolean(toolName));
  }

  _reconcileStaleJobs(force = false) {
    if (!force && this._getActiveJobCount() === 0) return false;
    this._ensureSchema();
    const { changed, activeJobCount, expiredJobs } = reconcileStaleJobsSql(this.sql, Date.now());
    this._activeJobCount = activeJobCount;
    if (Array.isArray(expiredJobs) && expiredJobs.length > 0) {
      const timeoutText = "Error: Background job timed out or was interrupted before completion.";
      const timeoutPayload = { ok: false, text: timeoutText };
      for (const job of expiredJobs) {
        this._cancelRuntimeForJob(job, timeoutText);
        notifyJobWaiters(this, job.id, { done: true, status: "error", mcpResult: this._toMcpResult(timeoutPayload) });
      }
    }
    return changed;
  }

  _pruneEphemeralApprovals(now = Date.now()) {
    this._ephemeralApprovals.prune(now);
    if (this._schemaReady && !this._deleted) {
      try {
        this.sql.exec("DELETE FROM ephemeral_approvals WHERE expires_at < ?", now);
      } catch {}
    }
  }

  _getEgoTaskLedger() {
    const v = this._getKv("egoTaskLedger", null);
    return v && typeof v === "object" && !Array.isArray(v) ? v : null;
  }

  _updateEgoTaskLedger(taskState) {
    if (!taskState || typeof taskState !== "object" || !taskState.taskId) return;
    if (taskState.status === "finished") {
      const cur = this._getEgoTaskLedger();
      if (!cur || cur.taskId === taskState.taskId) {
        this._setKv("egoTaskLedger", null);
      }
      return;
    }
    this._setKv("egoTaskLedger", {
      taskId: String(taskState.taskId),
      epoch: Number(taskState.epoch || 0),
      status: String(taskState.status || ""),
      handoffSeq: Number(taskState.handoffSeq || 0),
      updatedAt: Date.now(),
    });
  }

  _reconcileStaleApprovals(force = false) {
    this._pruneEphemeralApprovals();
    if (!force && this._getActiveApprovalCount() === 0) return false;
    this._ensureSchema();
    const now = Date.now();
    // Expire pending approvals whose indexed deadline_at elapsed (with legacy fallback for NULL deadline_at).
    const indexedPending = this.sql
      .exec("SELECT * FROM approvals WHERE status = 'pending' AND deadline_at IS NOT NULL AND deadline_at < ?", now)
      .toArray();
    let shortTtlExpired = false;
    for (const pr of indexedPending) {
      if (expirePendingApprovalRow(this, pr, pr.id, `Error: Operation (${pr.id}) expired before approval.`, now)) {
        shortTtlExpired = true;
      }
    }
    const legacyPending = this.sql
      .exec("SELECT * FROM approvals WHERE status = 'pending' AND deadline_at IS NULL")
      .toArray();
    for (const pr of legacyPending) {
      try {
        const parsed = JSON.parse(pr.args_json || "{}");
        if (parsed && Number.isFinite(Number(parsed.expiresAt)) && now > Number(parsed.expiresAt)) {
          if (expirePendingApprovalRow(this, pr, pr.id, `Error: Operation (${pr.id}) expired before approval.`, now)) {
            shortTtlExpired = true;
          }
        }
      } catch {}
    }
    const { changed, activeApprovalCount, expiredApprovals } = reconcileStaleApprovalsSql(
      this.sql,
      now,
      (r) => this._getApprovalExecutionTimeoutMs(r)
    );
    this._activeApprovalCount = activeApprovalCount;
    if (Array.isArray(expiredApprovals) && expiredApprovals.length > 0) {
      const timeoutText = "Error: Execution interrupted or timed out before completion.";
      const timeoutPayload = { ok: false, text: timeoutText };
      for (const ap of expiredApprovals) {
        this._ephemeralApprovals.delete(ap.id);
        this._cancelRuntimeForApproval(ap, timeoutText);
        notifyApprovalWaiters(this, ap.id, { done: true, mcpResult: this._toMcpResult(timeoutPayload) });
      }
    }
    return changed || shortTtlExpired;
  }

  async alarm() {
    if (this._deleted) return;
    if (!this._hydrated) await this._ensureStateHydrated();
    this._ensureKvLoaded();
    const apChanged = this._reconcileStaleApprovals(true);
    const jobChanged = this._reconcileStaleJobs(true);
    const tgRes = reconcileExpiredTaskGrants(this, Date.now());
    if (tgRes.changed) {
      await this._flushTgPersist();
    }
    if (apChanged || jobChanged || tgRes.activeChanged) {
      this._broadcastUi(() => ({
        type: "patch",
        ...(apChanged ? { approvals: this._queryApprovals() } : {}),
        ...(jobChanged ? { jobs: this._queryJobs() } : {}),
        ...(tgRes.activeChanged ? { taskGrant: getPublicTaskGrant(this) } : {}),
      }));
    }
    await this._scheduleNextApprovalAlarm();
  }

  _getClientSocket() {
    const list = this.ctx.getWebSockets("client");
    const openList = list.filter((ws) => ws.readyState === undefined || ws.readyState === 1);
    if (!openList.length) return null;
    let latest = openList[0];
    let bestAt = Number(latest.deserializeAttachment()?.connectedAt || 0);
    for (let i = 1; i < openList.length; i++) {
      const at = Number(openList[i].deserializeAttachment()?.connectedAt || 0);
      if (at >= bestAt) {
        bestAt = at;
        latest = openList[i];
      }
    }
    return latest;
  }

  _queryApprovals() {
    this._reconcileStaleApprovals();
    return projectApprovalsForUi(this, queryApprovalsSql(this.sql));
  }

  _queryCommands(summarize = false) {
    this._ensureSchema();
    return queryCommandsSql(this.sql, this._extRingBuffer, summarize);
  }

  _queryDiffs() {
    this._ensureSchema();
    return queryDiffsSql(this.sql);
  }

  _queryJobs() {
    this._reconcileStaleJobs();
    return queryJobsSql(this.sql);
  }

  _getDefaultDomainPolicy() {
    const saved = this._getKv("defaultDomainPolicy", null);
    return sanitizeDomainPolicy(saved, createDefaultDomainPolicy());
  }

  _getEffectiveDomainPolicy() {
    const saved = this._getKv("domainPolicy", null);
    const def = this._getDefaultDomainPolicy();
    if (!saved) return def;
    return sanitizeDomainPolicy(saved, def);
  }

  _getDeviceId() {
    return (
      this._authMeta?.deviceId ||
      this._getKv("auth_meta", null)?.deviceId ||
      this._uiDeviceId ||
      ""
    );
  }

  _getMetaPatch() {
    const clientWs = this._getClientSocket();
    const clientMeta = clientWs ? clientWs.deserializeAttachment() : null;
    const deviceId = this._getDeviceId();
    return {
      type: "patch",
      ...(deviceId ? { deviceId } : {}),
      online: Boolean(clientWs),
      deviceName: this._getKv("deviceName", null),
      clientInfo: clientMeta || null,
      mode: this._getKv("mode", DEFAULT_GATEWAY_MODE),
      automationStop: this._getAutomationStop(),
      ocrMode: this._getKv("ocrMode", "off"),
      stdSessionProbe: this._getKv("stdSessionProbe", false) === true,
      outputRedaction: true,
      workspaces: this._getKv("workspaces", []),
      domainPolicy: this._getEffectiveDomainPolicy(),
      defaultDomainPolicy: this._getDefaultDomainPolicy(),
      taskGrant: getPublicTaskGrant(this),
      externalToolsCount: this._getKv("externalTools", []).length,
      externalToolsState: getExternalToolListState(this),
      externalServersState: getExternalServerListState(this),
    };
  }

  _getSnapshot(summarizeCommands = false) {
    this._ensureMetricsLoaded();
    return {
      ...this._getMetaPatch(),
      type: "snapshot",
      approvals: this._queryApprovals(),
      jobs: this._queryJobs(),
      commands: this._queryCommands(summarizeCommands),
      diffs: this._queryDiffs(),
      automationMetrics: getAutomationMetricsSnapshot(this._metrics),
    };
  }

  _broadcastUi(payloadOrBuilder = null) {
    const uiSockets = this.ctx.getWebSockets("ui");
    if (!uiSockets.length) return;
    const rawPayload =
      typeof payloadOrBuilder === "function"
        ? payloadOrBuilder()
        : payloadOrBuilder || this._getSnapshot(true);
    const deviceId = this._getDeviceId();
    const payload =
      rawPayload && typeof rawPayload === "object" && deviceId && !rawPayload.deviceId
        ? { ...rawPayload, deviceId }
        : rawPayload;
    const msg = JSON.stringify(payload);
    for (const ws of uiSockets) {
      try {
        ws.send(msg);
      } catch {}
    }
  }

  async _sendToClient(ws, obj, beforeSend = null) {
    const jsonStr = JSON.stringify(obj);
    const att = ws.deserializeAttachment() || {};
    const caps = Array.isArray(att.caps) ? att.caps : [];
    if (jsonStr.length > WS_COMPRESS_THRESHOLD && caps.includes("deflate-raw") && typeof CompressionStream !== "undefined") {
      const framed = await compressDeflateRaw(jsonStr);
      if (framed.length <= WS_FRAME_MAX_BYTES) {
        if (typeof beforeSend === "function") beforeSend();
        ws.send(framed);
        return;
      }
    }
    if (jsonStr.length > WS_FRAME_MAX_BYTES) {
      throw new Error("RPC payload exceeds WebSocket frame budget");
    }
    if (typeof beforeSend === "function") beforeSend();
    ws.send(jsonStr);
  }

  _clientHasCap(cap, ws = null) {
    const targetWs = ws !== null ? ws : this._getClientSocket();
    const caps = Array.isArray(targetWs?.deserializeAttachment?.()?.caps) ? targetWs.deserializeAttachment().caps : [];
    return caps.includes(cap);
  }

  _ensureClientConnId(ws) {
    if (!ws) return "";
    const att = ws.deserializeAttachment() || {};
    if (typeof att.connId === "string" && att.connId) return att.connId;
    const connId = `conn_${randomToken(8)}`;
    ws.serializeAttachment({ ...att, connId });
    return connId;
  }

  _workspaceScopeSignature(list) {
    const normalized = sanitizeWorkspaces(list)
      .filter((w) => w.enabled)
      .map((w) => ({
        path: w.path,
        readOnly: Boolean(w.readOnly),
        allowedWriteGlobs: [...(w.allowedWriteGlobs || [])].sort(),
        forbiddenPaths: [...(w.forbiddenPaths || [])].sort(),
      }))
      .sort((a, b) => a.path.localeCompare(b.path) || Number(a.readOnly) - Number(b.readOnly) || canonicalJson(a).localeCompare(canonicalJson(b)));
    return canonicalJson(normalized);
  }

  _checkDiagnosticsDispatchPolicy(args = {}, mode = this._getKv("mode", DEFAULT_GATEWAY_MODE), opts = {}) {
    const targetWs = opts.ws !== undefined ? opts.ws : this._getClientSocket();
    if (opts.requireReady) {
      if (!targetWs || (targetWs.readyState !== undefined && targetWs.readyState !== 1)) {
        return {
          allowed: false,
          reason: "[READ-ONLY LOCKED] code_diagnostics aborted: local device is offline or disconnected.",
        };
      }
      if (this._getClientSocket() !== targetWs) {
        return {
          allowed: false,
          reason: "[READ-ONLY LOCKED] code_diagnostics aborted: active client connection was replaced.",
        };
      }
      const att = targetWs.deserializeAttachment?.() || {};
      if (!att.ready) {
        return {
          allowed: false,
          reason: "[READ-ONLY LOCKED] code_diagnostics aborted: client connection is not ready to confirm capabilities.",
        };
      }
      if (opts.expectedConnId && String(att.connId || "") !== String(opts.expectedConnId)) {
        return {
          allowed: false,
          reason: "[READ-ONLY LOCKED] code_diagnostics aborted: client connection identity changed.",
        };
      }
    }
    if (this._clientHasCap("diag-static-only", targetWs)) {
      return { allowed: true };
    }
    if (mode === "readonly") {
      return {
        allowed: false,
        reason: "[READ-ONLY LOCKED] code_diagnostics requires a client with 'diag-static-only' capability while gateway is in readonly mode.",
      };
    }
    const enabledWorkspaces = sanitizeWorkspaces(this._getKv("workspaces", [])).filter((w) => w.enabled);
    if (enabledWorkspaces.length === 0) {
      return {
        allowed: false,
        reason: "[READ-ONLY LOCKED] code_diagnostics cannot confirm a writable workspace for a legacy client without enabled workspaces.",
      };
    }
    if (enabledWorkspaces.some((w) => w.readOnly)) {
      return {
        allowed: false,
        reason: "[READ-ONLY LOCKED] code_diagnostics is blocked for legacy clients while any enabled workspace is readOnly (upgrade client for static-only diagnostics).",
      };
    }
    return { allowed: true };
  }

  _getAutomationStop() {
    const raw = this._getKv("automationStop", null);
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
      return { active: false, epoch: 0, rev: 0, stoppedAt: null, resumedAt: null, reason: "", lastOutcome: null };
    }
    return {
      active: Boolean(raw.active),
      epoch: Number.isInteger(Number(raw.epoch)) && Number(raw.epoch) >= 0 ? Number(raw.epoch) : 0,
      rev: Number.isSafeInteger(raw.rev) && raw.rev >= 0 ? raw.rev : 0,
      stoppedAt: Number.isFinite(Number(raw.stoppedAt)) ? Number(raw.stoppedAt) : null,
      resumedAt: Number.isFinite(Number(raw.resumedAt)) ? Number(raw.resumedAt) : null,
      reason: typeof raw.reason === "string" ? raw.reason : "",
      lastOutcome: raw.lastOutcome && typeof raw.lastOutcome === "object" ? raw.lastOutcome : null,
    };
  }

  _isAutomationStopped() {
    return this._getAutomationStop().active;
  }

  _automationStopMessage() {
    return "Error: [AUTOMATION STOPPED] All tool execution on this device is halted by administrator stop lock. Resume explicitly from Web Console (enters readonly mode) to re-enable access.";
  }

  _peekBoundProjectTaskPlan(approvalId, extSummary, knownDbRow = null) {
    if (!approvalId || !extSummary || extSummary.engine !== "project_test") return null;
    if (!isProjectTaskName(String(extSummary.originalName || ""))) return null;
    const dbRow =
      knownDbRow || this.sql.exec("SELECT * FROM approvals WHERE id = ?", String(approvalId)).toArray()[0];
    if (!dbRow || dbRow.status !== "pending") return null;
    const eph = this._ephemeralApprovals.peek(String(approvalId), Date.now());
    const binding = verifyApprovalPayloadBinding(dbRow, eph);
    if (binding.error) return null;
    const p = binding.payload;
    if (
      p.kind !== "external_tool" ||
      p.engine !== "project_test" ||
      p.name !== extSummary.name ||
      p.originalName !== extSummary.originalName ||
      p.serverId !== extSummary.serverId ||
      p.projectScope !== extSummary.projectScope
    ) {
      return null;
    }
    return parseProjectTaskArgs(p.args, p.projectScope);
  }

  _projectUiApproval(item, dbRow = null) {
    if (!item || !item.external_summary || item.external_summary.engine !== "project_test") return item;
    if (!isProjectTaskName(String(item.external_summary.originalName || ""))) return item;
    const { projectTaskPlan: _dropPlan, taskGrantTag: _dropTag, ...baseSummary } = item.external_summary;
    if (item.status !== "pending") {
      return { ...item, external_summary: baseSummary };
    }
    const plan = this._peekBoundProjectTaskPlan(item.id, baseSummary, dbRow);
    if (!plan) {
      return { ...item, external_summary: baseSummary };
    }
    return {
      ...item,
      external_summary: {
        ...item.external_summary,
        projectTaskPlan: plan,
      },
    };
  }

  _prepareToolDispatch(ws, toolName, rawArgs = {}, dispatchGuard = null) {
    const stopState = this._getAutomationStop();
    if (stopState.active) {
      return { ok: false, reason: this._automationStopMessage() };
    }
    if (
      dispatchGuard &&
      typeof dispatchGuard === "object" &&
      dispatchGuard.expectedStopEpoch !== undefined &&
      Number(dispatchGuard.expectedStopEpoch) !== stopState.epoch
    ) {
      return { ok: false, reason: "Error: [AUTOMATION STOPPED] Stop epoch changed before dispatch; re-submit under the current state." };
    }
    if (!ws || (ws.readyState !== undefined && ws.readyState !== 1)) {
      return { ok: false, reason: "Local device is offline. Start node client/index.mjs on your PC." };
    }
    if (this._getClientSocket() !== ws) {
      return { ok: false, reason: "Local client connection was replaced before dispatch." };
    }
    const att = ws.deserializeAttachment?.() || {};
    if (!att.ready) {
      return { ok: false, reason: "Local client is not ready (handshake incomplete)." };
    }
    if (dispatchGuard && typeof dispatchGuard === "object") {
      if (dispatchGuard.expectedWorkspaceSig !== undefined && dispatchGuard.expectedWorkspaceSig !== "") {
        const liveWsSig = this._workspaceScopeSignature(this._getKv("workspaces", []));
        if (liveWsSig !== dispatchGuard.expectedWorkspaceSig) {
          return { ok: false, reason: "Workspace policy changed before dispatch; re-submit the operation under the current workspace." };
        }
      }
      if (dispatchGuard.requireSameConnId && dispatchGuard.expectedConnId && String(att.connId || "") !== String(dispatchGuard.expectedConnId)) {
        return { ok: false, reason: "Local client connection identity changed before dispatch; re-submit the operation." };
      }
      if (dispatchGuard.expectedGrantId) {
        const gErr = checkActiveTaskGrantBeforeSend(
          this,
          dispatchGuard.expectedGrantId,
          dispatchGuard.expectedGrantEpoch,
          toolName
        );
        if (gErr) return { ok: false, reason: gErr };
      }
    }
    if (toolName && !BUILTIN_TOOL_NAMES.has(toolName)) {
      const policy = this._getEffectiveExternalPolicy(toolName);
      const original = this._fallbackOriginalName(toolName, policy?.originalName);
      const projectTask = policy?.engine === "project_test" && isProjectTaskName(original);
      if ((projectTask || isUnsafeBrowserCode(original)) && this._getKv("mode", DEFAULT_GATEWAY_MODE) !== "auto") {
        return { ok: false, reason: "Error: " + (projectTask ? "project_task" : original) + " is only allowed in auto mode." };
      }
      if (projectTask && !this._clientHasCap("project-task-v1", ws)) {
        return { ok: false, reason: "Error: Local client lacks required 'project-task-v1' capability." };
      }
    }
    if (toolName === "code_diagnostics") {
      const liveMode = this._getKv("mode", DEFAULT_GATEWAY_MODE);
      const diagCheck = this._checkDiagnosticsDispatchPolicy(rawArgs, liveMode, { ws, requireReady: true });
      if (!diagCheck.allowed) {
        return { ok: false, reason: diagCheck.reason };
      }
      const { __readonlyMode: _ignoredRo, ...cleanArgs } = rawArgs || {};
      const readonlyMode = liveMode === "readonly";
      const effectiveArgs = readonlyMode ? { ...cleanArgs, __readonlyMode: true } : cleanArgs;
      return {
        ok: true,
        args: effectiveArgs,
        connId: String(att.connId || ""),
        readonlyMode,
      };
    }
    return {
      ok: true,
      args: rawArgs,
      connId: String(att.connId || ""),
      readonlyMode: undefined,
    };
  }

  _makeToolCallBeforeSend(ws, toolName, rawArgs, prepared, dispatchGuard = null) {
    return () => {
      const recheck = this._prepareToolDispatch(ws, toolName, rawArgs, dispatchGuard);
      if (!recheck.ok) {
        throw new Error(recheck.reason);
      }
      if (prepared.connId && recheck.connId !== prepared.connId) {
        throw new Error("Local client connection identity changed before dispatch.");
      }
      if (toolName === "code_diagnostics" && recheck.readonlyMode !== prepared.readonlyMode) {
        throw new Error("[READ-ONLY LOCKED] Gateway mode changed during dispatch; retry code_diagnostics.");
      }
    };
  }

  _activateClientConnection(ws) {
    if (!ws) return "";
    const connId = this._ensureClientConnId(ws);
    const prevConnId = String(this._getKv("activeClientConnId", "") || "");
    if (connId !== prevConnId) {
      const staleConnId =
        (prevConnId && prevConnId !== connId && prevConnId) ||
        (this._tg.liveKeysConnId && this._tg.liveKeysConnId !== connId && this._tg.liveKeysConnId) ||
        (this._tg.active?.connId && this._tg.active.connId !== connId && this._tg.active.connId) ||
        "";
      if (staleConnId) {
        this._deleteEphemeralApprovalsByConn(staleConnId);
        revokeTaskGrant(this, "Client connection replaced", REVOKE_CONN);
      }
      const currentVer = this._getWorkspacesVersion();
      this._setKv("activeClientConnId", connId);
      this._setKv("mcpInstructions", "");
      this._setKv("mcpInstructionsMeta", {
        workspacesVersion: currentVer,
        connId,
        synced: false,
        updatedAt: Date.now(),
      });
    }
    return connId;
  }

  _invalidateMcpInstructions(nextVer) {
    this._setKv("workspacesVersion", nextVer);
    this._setKv("mcpInstructions", "");
    this._setKv("mcpInstructionsMeta", {
      workspacesVersion: nextVer,
      connId: "",
      synced: false,
      updatedAt: Date.now(),
    });
  }

  _syncClientConfig(extra = {}) {
    const ws = this._getClientSocket();
    if (!ws) return;
    const connId = this._ensureClientConnId(ws);
    const currentVer = this._getWorkspacesVersion();
    const workspacesVersion = currentVer > 0 ? currentVer : 1;
    if (currentVer <= 0) {
      this._setKv("workspacesVersion", workspacesVersion);
    }
    const payload = {
      type: "sync_config",
      mode: this._getKv("mode", DEFAULT_GATEWAY_MODE),
      ocrMode: this._getKv("ocrMode", "off"),
      workspaces: this._getKv("workspaces", []),
      workspacesVersion,
      connId,
      domainPolicy: this._getEffectiveDomainPolicy(),
      automationStop: this._getAutomationStop(),
      ...extra,
    };
    this._sendToClient(ws, payload).catch(() => {});
  }

  _broadcastMeta() {
    this._broadcastUi(() => this._getMetaPatch());
  }

  _emitApproval(item, dbRow = null) {
    this._broadcastUi(() => ({ type: "event", op: "approval_upsert", item: this._projectUiApproval(item, dbRow) }));
  }

  _notifyClientWaiters() {
    this._notifyWaiters(this._clientReadyWaiters);
    this._notifyWaiters(this._clientOnlineWaiters);
  }

  _getWorkspacesVersion() {
    return Number(this._getKv("workspacesVersion", 0) || 0);
  }

  _getExtMaps() {
    return {
      policies: this._getKv("externalPolicies", {}),
      modes: this._getKv("externalToolModes", {}),
    };
  }

  _abortSocketRpcs(targetWs, reason) {
    for (const [id, entry] of this.pendingRpc.entries()) {
      if (!targetWs || entry.ws === targetWs) {
        this._clearRpcTimers(entry);
        this.pendingRpc.delete(id);
        entry.reject(new Error(reason));
      }
    }
  }

  _clearRpcTimers(entry) {
    if (entry?.escalateTimer) {
      clearTimeout(entry.escalateTimer);
      entry.escalateTimer = null;
    }
    if (entry?.timer) {
      clearTimeout(entry.timer);
      entry.timer = null;
    }
  }

  _notifyWaiters(waiters) {
    while (waiters.length) {
      const w = waiters.shift();
      try {
        clearTimeout(w.timer);
        w.resolve();
      } catch {}
    }
  }

  _waitForClientReady(timeoutMs = 3500) {
    const ws = this._getClientSocket();
    if (ws && ws.deserializeAttachment()?.ready) {
      return Promise.resolve(ws);
    }
    if (!ws && (!this._lastClientDisconnectAt || Date.now() - this._lastClientDisconnectAt > 5000)) {
      return Promise.resolve(null);
    }
    return new Promise((resolve) => {
      const list = ws ? this._clientReadyWaiters : this._clientOnlineWaiters;
      const entry = {
        timer: setTimeout(() => {
          const idx = list.indexOf(entry);
          if (idx >= 0) list.splice(idx, 1);
          resolve(this._getClientSocket());
        }, timeoutMs),
        resolve: () => resolve(this._getClientSocket()),
      };
      list.push(entry);
    });
  }

  _isReadOnlyTool(name) {
    if (BUILTIN_READONLY_NAMES.has(name)) return true;
    const policies = this._getKv("externalPolicies", {});
    if (policies && typeof policies === "object" && policies[name]?.engine === "project_test") {
      return false;
    }
    const extTools = this._getKv("externalTools", []);
    if (Array.isArray(extTools)) {
      const found = extTools.find((t) => t && t.name === name);
      if (found?.annotations?.readOnlyHint) return true;
    }
    return false;
  }

  async _requireReadyClientWs(timeoutMs = this._clientReadyWaitMs || 3500, opts = {}) {
    if (this.pendingRpc.size >= MAX_INFLIGHT_RPC) {
      throw new Error("Gateway busy: too many concurrent in-flight tool calls");
    }
    const pinExistingWs = Boolean(opts.pinExistingWs);
    const initialWs = this._getClientSocket();
    const initialConnId = initialWs ? String(initialWs.deserializeAttachment?.()?.connId || "") : "";
    let ws = initialWs;
    if (!ws || !ws.deserializeAttachment()?.ready) {
      ws = await this._waitForClientReady(timeoutMs);
    }
    if (pinExistingWs && initialWs) {
      if (!ws || ws !== initialWs) {
        throw new Error("Local client connection was replaced while waiting for readiness.");
      }
      if (initialConnId && String(ws.deserializeAttachment?.()?.connId || "") !== initialConnId) {
        throw new Error("Local client connection identity changed while waiting for readiness.");
      }
    }
    if (!ws || (ws.readyState !== undefined && ws.readyState !== 1)) {
      throw new Error("Local device is offline. Start node client/index.mjs on your PC.");
    }
    if (!ws.deserializeAttachment()?.ready) {
      throw new Error("Local client is not ready (timed out waiting for client handshake).");
    }
    return ws;
  }

  async _callClient(method, params, timeoutMs = 45000, customId = "", dispatchGuard = null) {
    const stopState = this._getAutomationStop();
    if (stopState.active) {
      throw new Error(this._automationStopMessage());
    }
    const effectiveGuard =
      dispatchGuard && typeof dispatchGuard === "object"
        ? { expectedStopEpoch: stopState.epoch, ...dispatchGuard }
        : { expectedStopEpoch: stopState.epoch };
    const waitMs = Math.min(this._clientReadyWaitMs || 3500, Math.max(1, Number(timeoutMs) || 3500));
    const pinExistingWs = method === "tool_call" && params?.name === "code_diagnostics";
    const ws = await this._requireReadyClientWs(waitMs, { pinExistingWs });
    let sendParams = params;
    let beforeSend = null;
    if (method === "tool_call" && params && typeof params === "object") {
      const prepared = this._prepareToolDispatch(ws, params.name, params.args, effectiveGuard);
      if (!prepared.ok) {
        throw new Error(prepared.reason);
      }
      sendParams = { ...params, args: prepared.args };
      beforeSend = this._makeToolCallBeforeSend(ws, params.name, params.args, prepared, effectiveGuard);
    }
    const id = customId || `rpc_${randomToken(8)}`;
    return await new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pendingRpc.delete(id);
        this._sendCancelToClient(ws, id);
        reject(new Error(`RPC timeout after ${Math.round(timeoutMs / 1000)}s`));
      }, timeoutMs);

      this.pendingRpc.set(id, {
        resolve,
        reject,
        timer,
        ws,
        toolName: params?.name || "",
        args: params?.args || null,
      });
      this._sendToClient(ws, { type: method, id, ...sendParams }, beforeSend).catch((err) => {
        clearTimeout(timer);
        this.pendingRpc.delete(id);
        reject(err);
      });
    });
  }

  _waitForJobResult(jobId, timeoutMs = 20000) {
    return waitForJobResult(this, jobId, timeoutMs);
  }

  _settleJobRow(jobId, status, resultObj, knownJob = null) {
    return settleJobRow(this, jobId, status, resultObj, knownJob);
  }

  _finalizeEscalatedJob(jobId, rpcId, status, resultObj, onComplete = null) {
    return finalizeEscalatedJob(this, jobId, rpcId, status, resultObj, onComplete);
  }

  _insertRunningJob(params) {
    return insertRunningJob(this, params);
  }

  _sendCancelToClient(ws, rpcId) {
    return sendCancelToClient(this, ws, rpcId);
  }

  _callClientOrEscalate(toolName, args, opts = {}) {
    return callClientOrEscalate(this, toolName, args, opts);
  }

  _formatJobRunningResult(jobId, toolName, elapsedMs) {
    return formatJobRunningResult(jobId, toolName, elapsedMs);
  }

  async cancelJob(jobId) {
    return await cancelJobImpl(this, jobId);
  }

  async _callToolWithReconnectRetry(name, args, timeoutMs) {
    try {
      return await this._callClient("tool_call", { name, args }, timeoutMs);
    } catch (err) {
      if (
        err &&
        String(err.message || "").includes("Local client disconnected") &&
        this._isReadOnlyTool(name)
      ) {
        const ws = await this._waitForClientReady(this._clientReadyWaitMs || 3500);
        if (ws && ws.deserializeAttachment()?.ready) {
          return await this._callClient("tool_call", { name, args }, timeoutMs);
        }
      }
      throw err;
    }
  }

  _insertCommandAudit({ id, command, cwd, riskLevel, ok, status = "", exitCode, stdout, stderr, durationMs }) {
    this._ensureSchema();
    const createdAt = Date.now();
    const resolvedStatus = status ? String(status) : ok ? "ok" : "error";
    const row = {
      id,
      command: redactSensitiveText(String(command || "")).slice(0, 2000),
      cwd: String(cwd || ""),
      risk_level: String(riskLevel || "safe"),
      status: resolvedStatus,
      exit_code: exitCode,
      stdout: redactSensitiveText(String(stdout || "")).slice(0, 16000),
      stderr: redactSensitiveText(String(stderr || "")).slice(0, 8000),
      duration_ms: durationMs,
      created_at: createdAt,
    };
    this.sql.exec(
      `INSERT INTO commands (id, command, cwd, risk_level, status, exit_code, stdout, stderr, duration_ms, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      row.id,
      row.command,
      row.cwd,
      row.risk_level,
      row.status,
      row.exit_code,
      row.stdout,
      row.stderr,
      row.duration_ms,
      row.created_at
    );
    this._cmdInsertCount++;
    if (this._cmdInsertCount >= 50) {
      this._cmdInsertCount = 0;
      this.sql.exec("DELETE FROM commands WHERE seq <= COALESCE((SELECT seq FROM commands ORDER BY seq DESC LIMIT 1 OFFSET 499), 0)");
    }
    this._broadcastUi(() => ({ type: "event", op: "cmd_append", item: summarizeCommand(row) }));
  }

  async _executeShellAndRecord(command, cwd, timeoutSec, riskLevel, customRpcId = "", compact = true, overrideRpcTimeoutMs = 0, dispatchGuard = null) {
    const t0 = Date.now();
    const rpcTimeoutMs =
      Number.isFinite(Number(overrideRpcTimeoutMs)) && Number(overrideRpcTimeoutMs) > 0
        ? Math.max(1, Math.floor(Number(overrideRpcTimeoutMs)))
        : (timeoutSec + 10) * 1000;
    const res = await this._callClient(
      "tool_call",
      { name: "run_command", args: { command, cwd, timeout_sec: timeoutSec, compact: compact !== false } },
      rpcTimeoutMs,
      customRpcId,
      dispatchGuard
    );
    const meta = res.meta || {};
    this._insertCommandAudit({
      id: `cmd_${randomToken(6)}`,
      command,
      cwd,
      riskLevel,
      ok: Boolean(res.ok),
      exitCode: meta.exitCode ?? (res.ok ? 0 : -1),
      stdout: meta.stdout ?? res.text ?? "",
      stderr: meta.stderr ?? "",
      durationMs: meta.durationMs ?? (Date.now() - t0),
    });
    return res;
  }

  _recordExternalToolAudit(toolName, args, policy, res, durationMs, grantNote = "") {
    const serverId = policy?.serverId || "ext";
    const isEgo = policy?.engine === "ego" || Boolean(policy?.redactArgs);
    const isProjectTask =
      policy?.engine === "project_test" &&
      isProjectTaskName(this._fallbackOriginalName(toolName, policy.originalName));
    const reasonPrefix = !isProjectTask && args?.reason ? `(${redactSensitiveText(String(args.reason)).slice(0, 120)}) ` : "";
    const safeArgs = isProjectTask
      ? (args?.projectTaskSummary && typeof args.projectTaskSummary === "object"
          ? { projectTaskSummary: args.projectTaskSummary }
          : { omitted: "project_task_payload" })
      : sanitizeExternalArgsForDisplay(args || {}, { redactValues: isEgo });
    const summaryArgs = redactSensitiveText(JSON.stringify(safeArgs)).slice(0, 1500);
    const rawOutText = String(res?.text ?? "");
    const ptAuditRes = isProjectTask ? parseProjectTestResult(res) : null;
    const safeOutText = isProjectTask
      ? `[project_task output omitted from audit; status=${ptAuditRes?.status || (res?.ok ? "ok" : "error")}; ok=${Boolean(res?.ok)}; len=${rawOutText.length}]`
      : isEgo
        ? `[ego output omitted from audit; ok=${Boolean(res?.ok)}; len=${rawOutText.length}]`
        : redactSensitiveText(rawOutText).slice(0, 16000);
    const safeErrText = res?.ok
      ? ""
      : isProjectTask
        ? `[project_task error omitted from audit; len=${rawOutText.length}]`
        : redactSensitiveText(rawOutText).slice(0, isEgo ? 400 : 8000);
    const row = {
      id: `ext_${randomToken(6)}`,
      command: `[hub:${serverId}] ${toolName} ${grantNote ? `${grantNote} ` : ""}${reasonPrefix}${summaryArgs}`,
      cwd: `hub:${serverId}`,
      risk_level: policy?.mandatoryApproval ? "high" : (policy?.requireApproval ? "medium" : "safe"),
      status: res?.ok ? "ok" : "error",
      exit_code: res?.ok ? 0 : 1,
      stdout: safeOutText,
      stderr: safeErrText,
      duration_ms: res?.meta?.durationMs ?? durationMs,
      created_at: Date.now(),
    };

    if (!policy?.requireApproval && res?.ok) {
      this._extRingBuffer.unshift(row);
      if (this._extRingBuffer.length > 40) this._extRingBuffer.length = 40;
      this._broadcastUi(() => ({ type: "event", op: "cmd_append", item: summarizeCommand(row) }));
      this._extRingPendingFlush++;
      if (this._extRingPendingFlush >= 20) {
        this._extRingPendingFlush = 0;
        this._ensureSchema();
        this.sql.exec(
          `INSERT INTO commands (id, command, cwd, risk_level, status, exit_code, stdout, stderr, duration_ms, created_at)
           VALUES (?, ?, ?, 'safe', 'ok', 0, '', '', ?, ?)`,
          `ext_batch_${randomToken(5)}`,
          `[hub:${serverId}] batched 20 read-only external calls (latest: ${toolName})`,
          `hub:${serverId}`,
          row.duration_ms,
          row.created_at
        );
      }
      return;
    }

    this._insertCommandAudit({
      id: row.id,
      command: row.command,
      cwd: row.cwd,
      riskLevel: row.risk_level,
      ok: Boolean(res?.ok),
      exitCode: row.exit_code,
      stdout: row.stdout,
      stderr: row.stderr,
      durationMs: row.duration_ms,
    });
  }

  _insertDiffRow({ tool, filePath, diffText, checkpointId, batchId = "", batchItems = null }) {
    this._ensureSchema();
    const cleanItems = Array.isArray(batchItems) && batchItems.length > 0
      ? batchItems.slice(0, 50).map((f) => ({
          filePath: String(f?.filePath || ""),
          checkpointId: String(f?.checkpointId || ""),
          ...(f?.status ? { status: String(f.status) } : {}),
          ...(f?.rollbackStatus ? { rollbackStatus: String(f.rollbackStatus) } : {}),
          ...(f?.remainingModified !== undefined ? { remainingModified: Boolean(f.remainingModified) } : {}),
          ...(f?.restoredFrom ? { restoredFrom: String(f.restoredFrom) } : {}),
        }))
      : null;
    const row = {
      id: `dif_${randomToken(6)}`,
      tool: String(tool || ""),
      file_path: String(filePath || ""),
      diff_text: String(diffText || "").slice(0, 12000),
      checkpoint_id: String(checkpointId || ""),
      batch_id: String(batchId || ""),
      batch_items: cleanItems,
      created_at: Date.now(),
    };
    this.sql.exec(
      "INSERT INTO diffs (id, tool, file_path, diff_text, checkpoint_id, batch_id, batch_items_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
      row.id,
      row.tool,
      row.file_path,
      row.diff_text,
      row.checkpoint_id,
      row.batch_id,
      cleanItems ? JSON.stringify(cleanItems) : "",
      row.created_at
    );
    this._diffInsertCount++;
    if (this._diffInsertCount >= 50) {
      this._diffInsertCount = 0;
      this.sql.exec("DELETE FROM diffs WHERE seq <= COALESCE((SELECT seq FROM diffs ORDER BY seq DESC LIMIT 1 OFFSET 199), 0)");
    }
    this._broadcastUi(() => ({ type: "event", op: "diff_append", item: row }));
    return row.id;
  }

  _recordUnverifiedEditAudit(rpcId, toolName, args = {}, reason = "") {
    const targetPath =
      args?.path ||
      (Array.isArray(args?.files) && args.files[0]?.path) ||
      args?.summary ||
      toolName;
    const diffId = this._insertDiffRow({
      tool: toolName,
      filePath: String(targetPath || toolName),
      diffText: `[待核实 / UNVERIFIED] ${reason}（客户端未返回常规执行结果，可能仍在回滚或已中断，请核查目标文件实际内容）`,
      checkpointId: "",
    });
    let cmdId = "";
    if (args?.verify) {
      cmdId = `cmd_${randomToken(6)}`;
      this._insertCommandAudit({
        id: cmdId,
        command: `[verify:${toolName}] ${args.verify}`,
        cwd: args.verify_cwd || "",
        riskLevel: "safe",
        ok: false,
        status: "unverified",
        exitCode: -1,
        stdout: "",
        stderr: `[待核实] ${reason}`,
        durationMs: 0,
      });
    }
    if (rpcId) {
      if (this._unverifiedAudits.size >= 50) {
        const oldest = this._unverifiedAudits.keys().next().value;
        if (oldest !== undefined) this._unverifiedAudits.delete(oldest);
      }
      this._unverifiedAudits.set(rpcId, { diffId, cmdId });
    }
  }

  _recordDiffIfPresent(toolName, args, res) {
    const needsJournalNotice = Boolean(
      res?.meta?.conflict ||
      res?.meta?.journalCleanupFailed ||
      res?.meta?.journalStatus === "unconfirmed" ||
      res?.meta?.commitState === "unconfirmed"
    );
    const formatMetaBanner = (meta) => {
      if (!meta) return "";
      const tags = [];
      if (meta.conflict) tags.push(meta.reason ? `conflict=${meta.reason}` : "conflict");
      if (meta.txId) tags.push(`tx=${meta.txId}`);
      if (meta.journalStatus) tags.push(`journal=${meta.journalStatus}`);
      if (meta.commitState) tags.push(`commit=${meta.commitState}`);
      if (meta.journalCleanupFailed) tags.push("cleanup=failed");
      if (!tags.length && !meta.nextStep) return "";
      return `[${tags.join(", ")}]${meta.nextStep ? ` ${meta.nextStep}` : ""}\n`;
    };
    if (res && res.meta && (res.ok || res.meta.rolledBack === false || needsJournalNotice)) {
      const files = Array.isArray(res.meta.files) ? res.meta.files : null;
      const batchId = String(res.meta.batchId || "");
      const banner = formatMetaBanner(res.meta);
      if (res.ok === false && (res.meta.rolledBack === false || needsJournalNotice) && files && files.length > 0) {
        const remaining = files.filter((f) => f && f.remainingModified !== false && (f.diff || f.checkpointId));
        if (toolName === "rollback_batch" || remaining.length > 1 || needsJournalNotice) {
          this._insertDiffRow({
            tool: toolName,
            filePath: res.meta.filePath || `${remaining.length || files.length} files`,
            diffText: `${banner}${remaining.map((f) => f.diff).filter(Boolean).join("\n") || res.meta.diff || ""}`,
            checkpointId: remaining[0]?.checkpointId || res.meta.checkpointId || "",
            batchId,
            batchItems: toolName === "rollback_batch" || needsJournalNotice ? files : remaining,
          });
        } else if (remaining.length === 1) {
          const f = remaining[0];
          this._insertDiffRow({
            tool: toolName,
            filePath: f.filePath || args.path || "",
            diffText: `${banner}${f.diff || res.meta.diff || ""}`,
            checkpointId: f.checkpointId || "",
          });
        } else if (res.meta.diff || banner) {
          this._insertDiffRow({
            tool: toolName,
            filePath: res.meta.filePath || args.path || "",
            diffText: `${banner}${res.meta.diff || ""}`,
            checkpointId: res.meta.checkpointId || "",
          });
        }
      } else if (files && files.length > 1) {
        this._insertDiffRow({
          tool: toolName,
          filePath: res.meta.filePath || `${files.length} files`,
          diffText: `${banner}${res.meta.diff || files.map((f) => f?.diff).filter(Boolean).join("\n")}`,
          checkpointId: res.meta.checkpointId || files.find((f) => f?.checkpointId)?.checkpointId || "",
          batchId,
          batchItems: files,
        });
      } else if (res.meta.diff || banner) {
        this._insertDiffRow({
          tool: toolName,
          filePath: res.meta.filePath || args.path || "",
          diffText: `${banner}${res.meta.diff || ""}`,
          checkpointId: res.meta.checkpointId || "",
        });
      }
    }
    if (res?.meta?.verifyCommand) {
      const verifyOk = res.meta.verifyStatus
        ? res.meta.verifyStatus === "passed"
        : Number(res.meta.verifyExitCode) === 0;
      const verifyStatusOverride =
        res.meta.verifyStatus && res.meta.verifyStatus !== "passed" && res.meta.verifyStatus !== "failed"
          ? res.meta.verifyStatus
          : "";
      this._insertCommandAudit({
        id: `cmd_${randomToken(6)}`,
        command: `[verify:${toolName}] ${res.meta.verifyCommand}`,
        cwd: res.meta.verifyCwd || "",
        riskLevel: "safe",
        ok: verifyOk,
        status: verifyStatusOverride,
        exitCode: res.meta.verifyExitCode ?? -1,
        stdout: res.meta.verifyStdout || "",
        stderr: res.meta.verifyStderr || "",
        durationMs: res.meta.verifyDurationMs ?? 0,
      });
    }
  }

  _checkExistingApproval(approvalId, rejectedLabel = "Operation", expectedKind = null, matchSpec = null, mCtx = null) {
    return checkExistingApproval(this, approvalId, rejectedLabel, expectedKind, matchSpec, mCtx);
  }

  _enqueuePendingApproval(params) {
    return enqueuePendingApproval(this, params);
  }

  _sanitizeExternalTools(rawTools) {
    return sanitizeExternalTools(rawTools);
  }

  _fallbackOriginalName(exposedName, explicitOrig = "") {
    return fallbackOriginalName(exposedName, explicitOrig);
  }

  _sanitizeExternalPolicies(rawPolicies) {
    return sanitizeExternalPolicies(rawPolicies);
  }

  _getEffectiveExternalPolicy(name, cachedPolicies = null, cachedModes = null) {
    return getEffectiveExternalPolicy(this, name, cachedPolicies, cachedModes);
  }

  _sanitizeConfiguredServers(rawList) {
    return sanitizeConfiguredServers(rawList);
  }

  _isWriteBlockedInReadonly(name, args = {}) {
    if (isMutatingFileToolCall(name, args)) {
      return { blocked: true, reason: `Tool '${name}' modifies files and is blocked in readonly mode.` };
    }
    if (name === "code_diagnostics") {
      const diagCheck = this._checkDiagnosticsDispatchPolicy(args, "readonly");
      if (!diagCheck.allowed) {
        return { blocked: true, reason: diagCheck.reason };
      }
      return { blocked: false };
    }
    if (name === "run_command") {
      const { riskLevel } = assessCommandRisk(String(args.command || ""), "safe");
      if (riskLevel !== "safe") {
        return { blocked: true, reason: "Only strict read-only safe commands are allowed in readonly mode." };
      }
      return { blocked: false };
    }
    if (name === "hub_call") {
      const target = String(args.tool || "").trim();
      if (!target) return { blocked: false };
      return this._isWriteBlockedInReadonly(target, args.arguments || {});
    }
    if (name === "batch_tools") {
      const steps = Array.isArray(args.steps) ? args.steps : [];
      for (let i = 0; i < steps.length; i++) {
        const st = steps[i] || {};
        const stepTool = String(st.tool || st.name || "").trim();
        const check = this._isWriteBlockedInReadonly(stepTool, st.arguments || {});
        if (check.blocked) {
          return { blocked: true, reason: `batch_tools step ${i + 1} (${stepTool}): ${check.reason}` };
        }
      }
      return { blocked: false };
    }
    if (!BUILTIN_TOOL_NAMES.has(name)) {
      if (!this._isReadOnlyTool(name)) {
        return { blocked: true, reason: `External tool '${name}' is not marked readOnlyHint and is blocked in readonly mode.` };
      }
    }
    return { blocked: false };
  }

  async _trackCall(mCtx, fn) {
    try {
      const out = await fn();
      if (mCtx) {
        if (out?.escalated) mCtx.outcome = "escalatedReceipt";
        else {
          const res = out && "res" in out ? out.res : out;
          mCtx.outcome = res?.ok ? "executedOk" : "executedError";
        }
      }
      return out;
    } catch (err) {
      if (mCtx) mCtx.outcome = "executedError";
      throw err;
    }
  }

  _setCtxReject(mCtx) {
    if (mCtx) mCtx.outcome = mCtx.category === "approvalFetch" ? "blocked" : "rejected";
  }

  _executeExternalTool(name, args = {}, opts = {}, mCtx = null) {
    return executeExternalTool(this, name, args, opts, mCtx);
  }

  _toMcpResult(res) {
    const content =
      Array.isArray(res?.content) && res.content.length > 0
        ? res.content
        : [{ type: "text", text: String(res?.text ?? "") }];
    return { content, isError: !res?.ok };
  }

  async _executeBatchTools(spec, customRpcId = "", execCtx = null) {
    return await runBatchToolsExecution(this, spec, customRpcId, execCtx, BUILTIN_TOOL_NAMES);
  }

  async _executeBatchWithEscalation(spec, escalateMs = DEFAULT_ESCALATE_MS, totalTimeoutSec = 60, opts = {}) {
    return await runBatchWithEscalation(this, spec, escalateMs, DEFAULT_ESCALATE_MS, totalTimeoutSec, BUILTIN_TOOL_NAMES, opts);
  }

  waitForApprovalResult(approvalId, timeoutMs = 25000) {
    return waitForApprovalResultImpl(this, approvalId, timeoutMs);
  }

  async _handleToolCall(name, args = {}, opts = {}, mCtx = null) {
    const mode = this._getKv("mode", DEFAULT_GATEWAY_MODE);
    if (mCtx) mCtx.mode = mode === "auto" || mode === "bypass" || mode === "readonly" ? mode : "other";
    const escalateMs = opts.escalateMs ?? DEFAULT_ESCALATE_MS;

    if (name === "job_status") {
      return await handleJobStatusTool(this, args, mCtx);
    }

    if (name === "hub_search") {
      return await handleHubSearchTool(this, args, opts, mCtx);
    }

    if (name === "hub_call") {
      return await handleHubCallTool(this, args, mode, opts, mCtx);
    }

    if (mode === "readonly" && !args.approval_id) {
      const ro = this._isWriteBlockedInReadonly(name, args);
      if (ro.blocked) {
        this._setCtxReject(mCtx);
        return mcpText(`Error: [READ-ONLY LOCKED] ${ro.reason} Switch back to 'auto' or 'bypass' in Web Console to permit mutations.`, true);
      }
    }

    if (name === "batch_tools") {
      if (args.approval_id) {
        return this._checkExistingApproval(args.approval_id, "Batch pipeline", "batch_tools", null, mCtx);
      }
      if (args.reason && containsSensitiveCredential(args.reason)) {
        this._setCtxReject(mCtx);
        return reasonSecErr("batch_tools");
      }
      const rawSteps = Array.isArray(args.steps) ? args.steps : [];
      if (rawSteps.length < 1 || rawSteps.length > 12) {
        this._setCtxReject(mCtx);
        return mcpText("Error: batch_tools steps must be an array of 1 to 12 items.", true);
      }
      const execMode = args.mode === "parallel" ? "parallel" : "sequential";
      const stopOnError = args.stop_on_error !== false;
      const { policies: extPolicies, modes: extModes } = this._getExtMaps();
      const plan = normalizeAndPlanBatch({
        rawSteps,
        mode,
        execMode,
        extPolicies,
        extModes,
        builtinNames: BUILTIN_TOOL_NAMES,
        getEffectiveExternalPolicy: (toolName, p, m) => this._getEffectiveExternalPolicy(toolName, p, m),
        checkDiagnosticsPolicy: (stepArgs) => this._checkDiagnosticsDispatchPolicy(stepArgs, mode),
      });
      if (plan.errorText) {
        this._setCtxReject(mCtx);
        return mcpText(plan.errorText, true);
      }
      const { normalizedSteps, needsApproval, highestRisk, matchedRules, batchTimeoutSec, batchExecutionTimeoutMs } = plan;

      if (needsApproval) {
        const built = buildBatchDisplaySteps({
          normalizedSteps,
          extPolicies,
          extModes,
          builtinNames: BUILTIN_TOOL_NAMES,
          getEffectiveExternalPolicy: (toolName, p, m) => this._getEffectiveExternalPolicy(toolName, p, m),
        });
        if (built.error) {
          this._setCtxReject(mCtx);
          return mcpText(`Error: ${built.error}`, true);
        }
        const clonedSteps = cloneJsonValue(normalizedSteps) || [];
        return await this._enqueuePendingApproval({
          kind: "batch_tools",
          command: buildBatchPreviewCommand(built.displaySteps),
          cwd: "",
          timeoutSec: batchTimeoutSec,
          riskLevel: highestRisk,
          reason: String(args.reason || ""),
          matchedRules,
          mCtx,
          argsMeta: {
            mode: execMode,
            stopOnError,
            executionTimeoutMs: batchExecutionTimeoutMs,
            stepCount: clonedSteps.length,
            displaySteps: built.displaySteps,
            stepPolicySnapshots: built.stepPolicySnapshots,
          },
          ephemeralPayload: {
            kind: "batch_tools",
            steps: clonedSteps,
            mode: execMode,
            stopOnError,
            executionTimeoutMs: batchExecutionTimeoutMs,
          },
          extraMcpFields: {
            display_steps: built.displaySteps,
          },
          message:
            "One or more steps in batch_tools require human approval in the Web Console. Once approved there, call batch_tools again with approval_id.",
        });
      }

      const batchOutcome = await this._trackCall(mCtx, () =>
        this._executeBatchWithEscalation(
          { steps: normalizedSteps, mode: execMode, stopOnError },
          escalateMs,
          batchTimeoutSec,
          { executionTimeoutMs: batchExecutionTimeoutMs }
        )
      );
      if (batchOutcome.escalated) {
        return this._formatJobRunningResult(batchOutcome.jobId, "batch_tools", batchOutcome.elapsedMs);
      }
      return this._toMcpResult(batchOutcome.res);
    }

    if (name === "run_command") {
      if (args.approval_id) {
        return this._checkExistingApproval(args.approval_id, "Command", "command", null, mCtx);
      }
      const command = String(args.command || "");
      const cwd = String(args.cwd || "");
      const cmdErr = assertReviewableText(command, "run_command 命令", MAX_REVIEW_COMMAND_CHARS);
      if (cmdErr) {
        this._setCtxReject(mCtx);
        return mcpText(`Error: ${cmdErr}`, true);
      }
      if (cwd) {
        const cwdErr = assertReviewableText(cwd, "run_command cwd", MAX_REVIEW_PATH_CHARS);
        if (cwdErr) {
          this._setCtxReject(mCtx);
          return mcpText(`Error: ${cwdErr}`, true);
        }
      }
      if (args.reason && containsSensitiveCredential(args.reason)) {
        this._setCtxReject(mCtx);
        return reasonSecErr("run_command");
      }
      const timeoutSec = clampCommandTimeoutSec(args.timeout_sec);
      const compact = args.compact !== false;
      const { riskLevel, matchedRules } = assessCommandRisk(command, args.risk_level || "safe");
      if (mCtx) mCtx.risk = riskLevel === "safe" ? "low" : "elevated";
      if (mode === "auto" && riskLevel !== "safe") {
        return await this._enqueuePendingApproval({
          kind: "command",
          command,
          cwd,
          timeoutSec,
          riskLevel,
          reason: String(args.reason || ""),
          matchedRules,
          mCtx,
          argsMeta: {
            commandLen: command.length,
            cwd,
            timeoutSec,
            compact,
          },
          ephemeralPayload: {
            kind: "command",
            command,
            cwd,
            timeoutSec,
            compact,
          },
          message:
            "This command requires human approval in the Web Console. Once approved there, call run_command again with approval_id.",
        });
      }
      const t0 = Date.now();
      const maxTimeoutMs = Math.max(45000, (timeoutSec + 10) * 1000);
      const callOutcome = await this._trackCall(mCtx, () =>
        this._callClientOrEscalate(
          "run_command",
          { command, cwd: args.cwd || "", timeout_sec: timeoutSec, compact },
          {
            maxTimeoutMs,
            escalateMs,
            summary: `run_command: ${command.slice(0, 120)}`,
            onComplete: (res) => {
              const meta = res?.meta || {};
              this._insertCommandAudit({
                id: `cmd_${randomToken(6)}`,
                command,
                cwd: args.cwd || "",
                riskLevel,
                ok: Boolean(res?.ok),
                exitCode: meta.exitCode ?? (res?.ok ? 0 : -1),
                stdout: meta.stdout ?? res?.text ?? "",
                stderr: meta.stderr ?? "",
                durationMs: meta.durationMs ?? (Date.now() - t0),
              });
            },
          }
        )
      );
      if (callOutcome.escalated) {
        return this._formatJobRunningResult(callOutcome.jobId, "run_command", callOutcome.elapsedMs);
      }
      return mcpText(callOutcome.res.text, !callOutcome.res.ok);
    }

    if (name === "edit_file" || name === "edit_files_batch") {
      if (args.approval_id) {
        return this._checkExistingApproval(args.approval_id, "Edit & Verify", "edit_verify", null, mCtx);
      }
      const verifyCmd = typeof args.verify === "string" ? args.verify.trim() : "";
      if (verifyCmd) {
        const verifyCwd = String(args.verify_cwd || "");
        const editCmdErr = assertReviewableText(verifyCmd, `${name} verify 命令`, MAX_REVIEW_COMMAND_CHARS);
        if (editCmdErr) {
          this._setCtxReject(mCtx);
          return mcpText(`Error: ${editCmdErr}`, true);
        }
        if (verifyCwd && containsSensitiveCredential(verifyCwd)) {
          this._setCtxReject(mCtx);
          return mcpText(`Error: ${name} verify_cwd 包含明文敏感凭据，已拒绝执行。请改用安全引用。`, true);
        }
        if (args.reason && containsSensitiveCredential(args.reason)) {
          this._setCtxReject(mCtx);
          return reasonSecErr(name);
        }
        const approvalTimeoutSec = getEditVerifyApprovalTimeoutSec(args.verify_timeout_sec);
        const { riskLevel, matchedRules } = assessCommandRisk(verifyCmd, "safe");
        if (mCtx && riskLevel !== "safe") mCtx.risk = "elevated";
        if (mode === "auto" && riskLevel !== "safe") {
          const editDisplay = buildEditVerifyDisplay({ name, args, verifyCmd, verifyCwd });
          if (editDisplay.error) {
            this._setCtxReject(mCtx);
            return mcpText(`Error: ${editDisplay.error}`, true);
          }
          const clonedArgs = cloneJsonValue(args) || {};
          return await this._enqueuePendingApproval({
            kind: "edit_verify",
            command: `${name} + verify: ${verifyCmd}`,
            cwd: verifyCwd,
            timeoutSec: approvalTimeoutSec,
            riskLevel,
            reason: String(args.reason || ""),
            matchedRules,
            mCtx,
            argsMeta: {
              toolName: name,
              verifyCmd,
              verifyCwd,
              timeoutSec: approvalTimeoutSec,
              editSummary: editDisplay.summary,
            },
            ephemeralPayload: {
              kind: "edit_verify",
              name,
              args: clonedArgs,
              verifyCmd,
              verifyCwd,
              timeoutSec: approvalTimeoutSec,
            },
            extraMcpFields: {
              edit_summary: editDisplay.summary,
            },
            message:
              "The inline verify command requires human approval in the Web Console. Once approved there, call the tool again with approval_id.",
          });
        }
        const maxTimeoutMs = getEditVerifyRpcTimeoutMs(args.verify_timeout_sec);
        const callOutcome = await this._trackCall(mCtx, () =>
          this._callClientOrEscalate(name, args, {
            maxTimeoutMs,
            escalateMs,
            summary: `${name} + verify: ${verifyCmd.slice(0, 100)}`,
            onComplete: (res) => this._recordDiffIfPresent(name, args, res),
          })
        );
        if (callOutcome.escalated) {
          return this._formatJobRunningResult(callOutcome.jobId, name, callOutcome.elapsedMs);
        }
        return this._toMcpResult(callOutcome.res);
      }
      const res = await this._trackCall(mCtx, () => this._callToolWithReconnectRetry(name, args, 45000));
      this._recordDiffIfPresent(name, args, res);
      return this._toMcpResult(res);
    }

    if (name === "delete_file") {
      if (args.approval_id) {
        return this._checkExistingApproval(args.approval_id, "Deletion", "delete_file", null, mCtx);
      }
      if (args.reason && containsSensitiveCredential(args.reason)) {
        this._setCtxReject(mCtx);
        return reasonSecErr("delete_file");
      }
      const rawPath = String(args.path || "").trim();
      if (!rawPath || rawPath === "." || rawPath === "./" || rawPath === ".\\") {
        const res = await this._trackCall(mCtx, () => this._callClient("tool_call", { name, args }, 45000));
        this._recordDiffIfPresent("delete_file", args, res);
        return mcpText(res.text, !res.ok);
      }
      if (mCtx) mCtx.risk = "elevated";
      if (mode === "auto") {
        const pathErr = assertReviewableText(rawPath, "delete_file 路径", MAX_REVIEW_PATH_CHARS);
        if (pathErr) {
          this._setCtxReject(mCtx);
          return mcpText(`Error: ${pathErr}`, true);
        }
        return await this._enqueuePendingApproval({
          kind: "delete_file",
          command: `delete_file: ${rawPath}`,
          cwd: "",
          timeoutSec: 45,
          riskLevel: "high",
          reason: String(args.reason || ""),
          matchedRules: ["destructive_delete"],
          mCtx,
          argsMeta: {
            path: rawPath,
            timeoutSec: 45,
          },
          ephemeralPayload: {
            kind: "delete_file",
            path: rawPath,
            timeoutSec: 45,
          },
          message:
            "Deleting files requires human approval in the Web Console. Once approved there, call delete_file again with approval_id.",
        });
      }
      const res = await this._trackCall(mCtx, () => this._callClient("tool_call", { name, args }, 45000));
      this._recordDiffIfPresent("delete_file", args, res);
      return mcpText(res.text, !res.ok);
    }

    if (name === "code_diagnostics") {
      if (mCtx) mCtx.risk = this._clientHasCap("diag-static-only") ? "low" : "unknown";
      const diagCheck = this._checkDiagnosticsDispatchPolicy(args, mode);
      if (!diagCheck.allowed) {
        this._setCtxReject(mCtx);
        return mcpText(`Error: ${diagCheck.reason}`, true);
      }
      const maxTimeoutMs = Math.max(45000, (clampDiagnosticsTimeoutSec(args.timeout_sec) + 10) * 1000);
      const { __readonlyMode: _ignoredRo, ...cleanArgs } = args || {};
      const callOutcome = await this._trackCall(mCtx, () =>
        this._callClientOrEscalate("code_diagnostics", cleanArgs, {
          maxTimeoutMs,
          escalateMs,
          summary: `code_diagnostics: ${String(args.path || ".").slice(0, 120)}`,
        })
      );
      if (callOutcome.escalated) {
        return this._formatJobRunningResult(callOutcome.jobId, "code_diagnostics", callOutcome.elapsedMs);
      }
      return this._toMcpResult(callOutcome.res);
    }

    if (BUILTIN_TOOL_NAMES.has(name)) {
      if (mCtx && BUILTIN_READONLY_NAMES.has(name)) mCtx.risk = "low";
      const res = await this._trackCall(mCtx, () => this._callToolWithReconnectRetry(name, args, 45000));
      this._recordDiffIfPresent(name, args, res);
      return this._toMcpResult(res);
    }

    return await this._executeExternalTool(name, args, opts, mCtx);
  }

  _recordMcpFailure(ip, limit = 30, windowMs = 15 * 60 * 1000) {
    const key = String(ip || "local");
    const now = Date.now();
    let entry = this._mcpFailBuckets.get(key);
    if (!entry || now >= entry.resetAt) {
      if (this._mcpFailBuckets.size >= 512) {
        const firstKey = this._mcpFailBuckets.keys().next().value;
        if (firstKey !== undefined) this._mcpFailBuckets.delete(firstKey);
      }
      entry = { count: 1, resetAt: now + windowMs };
      this._mcpFailBuckets.set(key, entry);
      return;
    }
    entry.count++;
  }

  _peekMcpRateLimit(ip, limit = 30) {
    const key = String(ip || "local");
    const entry = this._mcpFailBuckets.get(key);
    const now = Date.now();
    if (!entry || now >= entry.resetAt) {
      if (entry) this._mcpFailBuckets.delete(key);
      return { allowed: true };
    }
    if (entry.count >= limit) {
      return { allowed: false, retryAfterSec: Math.max(1, Math.ceil((entry.resetAt - now) / 1000)) };
    }
    return { allowed: true };
  }

  // ---- Native Workers RPC Methods ----

  async verifyMcpRequest(deviceId, authCtx, ip = "local") {
    if (this._deleted) return { valid: false };
    if (!this._hydrated) await this._ensureStateHydrated();
    const rl = this._peekMcpRateLimit(ip);
    if (!rl.allowed) return { valid: false, rateLimited: true, retryAfterSec: rl.retryAfterSec };

    let meta = this._authMeta;
    if (!meta) {
      const hasKvTable =
        this._schemaReady ||
        this.sql.exec("SELECT name FROM sqlite_master WHERE type='table' AND name='kv'").toArray().length > 0;
      if (hasKvTable) {
        this._ensureKvLoaded();
        meta = this._authMeta;
      }
      if (!meta) {
        // Cold-miss guardrail: verify device existence BEFORE touching/creating SQLite tables.
        const reg = getReg(this.env);
        const regMeta = await reg.getDeviceAuthMeta(deviceId);
        if (!regMeta?.exists) {
          this._deleted = true;
          return { valid: false };
        }
        meta = {
          deviceId: regMeta.deviceId,
          tokenEpoch: regMeta.tokenEpoch,
          gatewayTokenHash: regMeta.gatewayTokenHash,
          deviceSecretHash: regMeta.deviceSecretHash,
          deleted: false,
        };
        this._setKv("auth_meta", meta);
      }
    }

    if (!meta || meta.deleted) {
      return { valid: false };
    }

    if (!authCtx || authCtx.type === "none") {
      return { valid: false };
    }

    const okA = async (via, tag, val, extra) => ({
      valid: true,
      via,
      ...extra,
      ...(this._getKv("stdSessionProbe", false) === true ? { stdSessionProbe: true } : {}),
      authFp: await sha256Base64Url(`${tag}:${deviceId}:${meta.tokenEpoch}:${val}`),
    });
    if (authCtx.type === "v2") {
      const p = authCtx.payload;
      if (p && p.d === deviceId && Number(p.e || 0) >= Number(meta.tokenEpoch || 0) && Number(p.exp || 0) > Date.now()) {
        return okA("oauth_v2", "v2", JSON.stringify(p));
      }
      this._recordMcpFailure(ip);
      return { valid: false };
    }

    const token = String(authCtx.token || "");
    if (!token) return { valid: false };

    if (meta.gatewayTokenHash) {
      const tokHash = await sha256Base64Url(token);
      if (timingSafeEqualBytes(b64UrlToBytes(tokHash), b64UrlToBytes(meta.gatewayTokenHash))) {
        return okA("gateway_token", "gw", meta.gatewayTokenHash);
      }
    }

    if (token.startsWith("gmcp_at_") && !token.startsWith("gmcp_at_v2.")) {
      const reg = getReg(this.env);
      const legacy = await reg.verifyOpaqueToken(token, deviceId);
      if (legacy?.valid) return okA(legacy.via, "op", token, legacy);
    }

    this._recordMcpFailure(ip);
    return { valid: false };
  }

  async issueTaskSession(deviceId, authFp, opts = undefined) {
    if (!this._hydrated) await this._ensureStateHydrated();
    const metrics = this._metrics;
    const sid = await issueTaskSession(
      this,
      deviceId,
      authFp,
      opts?.grantEligible === false ? { grantEligible: false } : undefined
    );
    if (sid) {
      recordSessionIssued(metrics);
      this._persistMetrics(metrics);
    }
    return sid;
  }

  async endTaskSession(sid, authFp) {
    if (!this._hydrated) await this._ensureStateHydrated();
    return endTaskSession(this, sid, authFp);
  }

  async revokeTaskGrant(id) {
    if (this._deleted) return failRes(410, "Device deleted");
    if (!this._hydrated) await this._ensureStateHydrated();
    const cleanId = typeof id === "string" ? id.trim() : "";
    if (!cleanId) return failRes(400, "Invalid id");
    const revoked = revokeTaskGrant(this, "Revoked", { expectedId: cleanId });
    await this._flushTgPersist();
    return revoked ? { ok: true, status: 200, taskGrant: null } : failRes(409, "Grant mismatch");
  }

  async mcpTools(modeOverride = null) {
    if (!this._hydrated) await this._ensureStateHydrated();
    const baseSchemas = builtinSchemas(isSchemaMode(modeOverride) ? modeOverride : this._getKv("schemaMode", "default"));
    if (this._deleted) return { tools: baseSchemas };
    const cached = this._toolsLists.get(baseSchemas);
    if (cached) return { tools: cached };
    const extTools = this._getKv("externalTools", []);
    const { policies, modes } = this._getExtMaps();
    const srvModes = this._getKv("externalServerModes", {});
    const directExt = [];
    let catalogCount = 0;
    if (Array.isArray(extTools)) {
      for (const t of extTools) {
        const eff = this._getEffectiveExternalPolicy(t.name, policies, modes);
        if (eff?.disabled) continue;
        const srvId = eff?.serverId || "hub";
        if (srvModes && srvModes[srvId] === "catalog") {
          catalogCount++;
        } else {
          directExt.push(t);
        }
      }
    }
    const fullList = [
      ...baseSchemas,
      ...directExt,
      ...(catalogCount > 0 ? CATALOG_TOOLS_SCHEMA : []),
    ];
    this._toolsLists.set(baseSchemas, fullList);
    return { tools: fullList };
  }

  async setSchemaMode(mode) {
    if (!isSchemaMode(mode)) {
      return failRes(400, "schemaMode must be 'default', 'compat' or 'compact'");
    }
    this._setKv("schemaMode", mode);
    this._broadcastUi(() => ({ type: "patch", schemaMode: mode }));
    return { ok: true, schemaMode: mode };
  }

  async mcpInstructions() {
    if (!this._hydrated) await this._ensureStateHydrated();
    if (this._deleted || this._isAutomationStopped()) return "";
    const activeWs = this._getClientSocket();
    const activeConnId = String(activeWs?.deserializeAttachment?.()?.connId || "");
    if (!activeWs || !activeConnId) return "";
    const storedActiveConnId = String(this._getKv("activeClientConnId", "") || "");
    if (storedActiveConnId && storedActiveConnId !== activeConnId) return "";
    const currentVer = this._getWorkspacesVersion();
    if (currentVer <= 0) return "";
    const meta = this._getKv("mcpInstructionsMeta", null);
    if (
      !meta ||
      meta.synced !== true ||
      Number(meta.workspacesVersion || 0) !== currentVer ||
      String(meta.connId || "") !== activeConnId
    ) {
      return "";
    }
    return String(this._getKv("mcpInstructions", "") || "");
  }

  async mcpCall(name, args = {}, opts = {}) {
    if (!this._hydrated) await this._ensureStateHydrated();
    // Keep completions that race a purge out of the replacement window.
    const metrics = this._metrics;
    const safeArgs = args || {};
    const mCtx = createMcpMetricCtx(name, safeArgs);
    try {
      if (this._deleted) {
        mCtx.outcome = mCtx.category === "approvalFetch" ? "blocked" : mCtx.category === "polling" || mCtx.category === "discovery" ? "error" : "rejected";
        return mcpText("Error: Device deleted.", true);
      }
      if (this._isAutomationStopped()) {
        mCtx.outcome = mCtx.category === "approvalFetch" ? "blocked" : mCtx.category === "polling" || mCtx.category === "discovery" ? "error" : "rejected";
        return mcpText(this._automationStopMessage(), true);
      }
      return await this._handleToolCall(name, safeArgs, opts || {}, mCtx);
    } catch (err) {
      if (!mCtx.outcome) mCtx.outcome = "error";
      return mcpText(`Error: ${err.message}`, true);
    } finally {
      recordMcpDecision(metrics, mCtx);
      this._persistMetrics(metrics);
    }
  }

  async syncAuthMeta(meta) {
    if (!meta || typeof meta !== "object") return { ok: false };
    if (!this._hydrated) await this._ensureStateHydrated();
    this._deleted = Boolean(meta.deleted);
    const prev = this._getKv("auth_meta", {}) || {};
    const nextAuthMeta = {
      deviceId: meta.deviceId || prev.deviceId || "",
      tokenEpoch: Number(meta.tokenEpoch || prev.tokenEpoch || 1000),
      gatewayTokenHash: meta.gatewayTokenHash || prev.gatewayTokenHash || "",
      deviceSecretHash: meta.deviceSecretHash || prev.deviceSecretHash || "",
      deleted: Boolean(meta.deleted),
    };
    if (
      nextAuthMeta.deleted ||
      (prev.tokenEpoch !== undefined && Number(prev.tokenEpoch) !== nextAuthMeta.tokenEpoch) ||
      (prev.gatewayTokenHash && prev.gatewayTokenHash !== nextAuthMeta.gatewayTokenHash)
    ) {
      revokeTaskGrant(this, "Auth changed", { clearPending: true, clearSessions: true, clearLiveKeys: true });
    }
    this._setKv("auth_meta", nextAuthMeta);
    if (typeof meta.deviceName === "string" && meta.deviceName.trim()) {
      const cleanName = meta.deviceName.trim().slice(0, 64);
      this._setKv("deviceName", cleanName);
      this.pendingDeviceName = cleanName;
    }
    if (meta.gatewayToken) {
      if (this._getClientSocket()) {
        this._syncClientConfig({ gatewayToken: meta.gatewayToken });
      } else {
        this.pendingGatewayToken = meta.gatewayToken;
      }
    }
    return { ok: true };
  }

  async markDeletedAndKick() {
    this._ephemeralApprovals.clear();
    this._deleted = true;
    const hasKvTable =
      this._schemaReady ||
      this.sql.exec("SELECT name FROM sqlite_master WHERE type='table' AND name='kv'").toArray().length > 0;
    if (hasKvTable) {
      const prev = this._getKv("auth_meta", {}) || {};
      this._setKv("auth_meta", { ...prev, deleted: true });
      this._setKv("activeClientConnId", "");
      this._setKv("mcpInstructions", "");
      this._setKv("mcpInstructionsMeta", { workspacesVersion: 0, connId: "", synced: false, updatedAt: Date.now() });
    }
    revokeTaskGrant(this, "Device deleted", REVOKE_ALL_SILENT);
    this._closeSockets("client", 4001, "Device deleted");
    this._closeSockets("ui", 4001, "Device deleted");
    this._abortSocketRpcs(null, "Device deleted");
    for (const [apId] of this._approvalWaiters.entries()) {
      notifyApprovalWaiters(this, apId, {
        done: true,
        mcpResult: mcpText("Error: Device deleted.", true),
      });
    }
    for (const [jobId] of this._jobWaiters.entries()) {
      notifyJobWaiters(this, jobId, {
        done: true,
        status: "error",
        mcpResult: mcpText("Error: Device deleted.", true),
      });
    }
    this._notifyClientWaiters();
    return { ok: true };
  }

  async purgeAll() {
    this.pendingGatewayToken = null;
    this.pendingDeviceName = null;
    this._kvCache.clear();
    this._kvLoaded = false;
    this._schemaReady = false;
    this._hydrated = true;
    this._hydratePromise = null;
    this._metricsLoaded = true;
    this._tgWriteSeq += 1;
    this._toolsLists.clear();
    this._extRingBuffer = [];
    this._extRingPendingFlush = 0;
    this._ephemeralApprovals.clear();
    revokeTaskGrant(this, "Device purged", REVOKE_ALL_SILENT);
    this._metrics = createAutomationMetrics();
    this._activeApprovalCount = 0;
    this._activeJobCount = 0;
    this._deleted = true;
    this._authMeta = { deleted: true };
    try {
      await this.ctx.storage.deleteAll();
    } catch {
      this._ensureSchema();
      this.sql.exec("DELETE FROM kv");
      this.sql.exec("DELETE FROM commands");
      this.sql.exec("DELETE FROM diffs");
      this.sql.exec("DELETE FROM approvals");
      this.sql.exec("DELETE FROM jobs");
      this.sql.exec("DELETE FROM ephemeral_approvals");
    }
    return { ok: true };
  }

  _closeSockets(tag, code, reason) {
    for (const ws of this.ctx.getWebSockets(tag)) {
      try {
        ws.close(code, reason);
      } catch {}
    }
  }

  _withdrawPendingApprovals(reason) {
    let withdrawn = 0;
    for (const ap of this.sql.exec("SELECT * FROM approvals WHERE status = 'pending'").toArray()) {
      if (rejectPendingApprovalRow(this, ap, ap.id, reason, true, "withdrawn")) {
        withdrawn++;
      }
    }
    this._ephemeralApprovals.clear();
    return withdrawn;
  }

  async kickUi() {
    this._closeSockets("ui", 4003, "Session invalidated");
    if (!this._hydrated) await this._ensureStateHydrated();
    this._ensureKvLoaded();
    // Keep same-connection liveKeys so a new session after re-login remains eligible;
    // revoke active grant, clear pending grants/sessions, and withdraw all pending approvals without aborting independent in-flight calls.
    revokeTaskGrant(this, "Admin password changed", { ...REVOKE_STOP, broadcast: false });
    this._withdrawPendingApprovals("Error: Admin password changed; pending approval withdrawn.");
    await this._flushTgPersist();
    return { ok: true };
  }

  async getStateSnapshot() {
    if (!this._hydrated) await this._ensureStateHydrated();
    return this._getSnapshot(false);
  }

  async getStateMeta() {
    if (!this._hydrated) await this._ensureStateHydrated();
    const { type: _t, ...meta } = this._getMetaPatch();
    return meta;
  }

  async getCommandDetail(cmdId) {
    const id = String(cmdId || "");
    if (!id) return null;
    const fromBuf = this._extRingBuffer.find((c) => c.id === id);
    if (fromBuf) return fromBuf;
    this._ensureSchema();
    const rows = this.sql
      .exec(
        "SELECT id, command, cwd, risk_level, status, exit_code, stdout, stderr, duration_ms, created_at FROM commands WHERE id = ?",
        id
      )
      .toArray();
    return rows.length ? rows[0] : null;
  }

  async stopAllAutomation(reason = "") {
    if (this._deleted) {
      return failRes(410, "Device deleted");
    }
    if (!this._hydrated) await this._ensureStateHydrated();
    this._ensureKvLoaded();
    const now = Date.now();
    const prev = this._getAutomationStop();
    const alreadyStopped = prev.active;
    const nextEpoch = alreadyStopped ? prev.epoch : prev.epoch + 1;
    const stoppedAt = alreadyStopped && prev.stoppedAt ? prev.stoppedAt : now;
    const cleanReason = redactSensitiveText(String(reason || "")).slice(0, 200);
    const clientWs = this._getClientSocket();
    const clientConnected = Boolean(clientWs && (clientWs.readyState === undefined || clientWs.readyState === 1));
    const clientSupportsStop = Boolean(clientConnected && this._clientHasCap("automation-stop", clientWs));
    const clientSupportsCancel = Boolean(clientConnected && this._clientHasCap("cancel", clientWs));

    // Persist latch BEFORE cancelling/sending so concurrent calls and DO reloads immediately fail closed.
    const nextStop = {
      active: true,
      epoch: nextEpoch,
      rev: prev.rev + 1,
      stoppedAt,
      resumedAt: prev.resumedAt,
      reason: alreadyStopped && !cleanReason ? prev.reason : cleanReason,
      lastOutcome: prev.lastOutcome,
    };
    this._setKv("automationStop", nextStop);
    this._setKv("stdSessionProbe", false);
    // Keep same-connection liveKeys (eligibility metadata only, not user approval) so new sessions work after resume->auto;
    // active grants, pending task grants, and all sessions are strictly cleared.
    revokeTaskGrant(this, "Automation stopped", REVOKE_STOP);
    this._notifyClientWaiters();

    const pendingApprovalsCancelled = this._withdrawPendingApprovals(
      "Error: [AUTOMATION STOPPED] Pending approval withdrawn by emergency stop."
    );

    const seenRpcs = new Set();
    let inFlightRpcsCancelRequested = 0;
    let inFlightRpcsWithoutCancelCap = 0;
    const trackAndCancel = (rpcId, toolName, fallbackArgs, errText, alwaysAuditWrite = false) => {
      const entry = rpcId ? this.pendingRpc.get(rpcId) : null;
      const resolvedTool = toolName || entry?.toolName || "";
      if (rpcId && !seenRpcs.has(rpcId) && (entry || this._activeBatchRuns.has(rpcId))) {
        seenRpcs.add(rpcId);
        const targetWs = entry?.ws || clientWs;
        const canCancel = Boolean(
          targetWs &&
            (targetWs.readyState === undefined || targetWs.readyState === 1) &&
            this._clientHasCap("cancel", targetWs)
        );
        if (canCancel) inFlightRpcsCancelRequested++;
        else inFlightRpcsWithoutCancelCap++;
      }
      this._cancelRpcAndBatch(rpcId, resolvedTool, entry?.args || fallbackArgs, errText, alwaysAuditWrite);
    };

    const uncertainText = clientSupportsCancel
      ? "Error: [AUTOMATION STOPPED / 取消结果待核实] Cancel signal sent to client, but already-dispatched operations may still complete or leave partial side effects. Verify target files/systems."
      : "Error: [AUTOMATION STOPPED / 无法确认取消] Client is offline or does not support tool_cancel; already-dispatched operation may still run or finish. Verify target files/systems.";

    let executingApprovalsUncertain = 0;
    const executingRows = this.sql.exec("SELECT * FROM approvals WHERE status = 'executing'").toArray();
    for (const ap of executingRows) {
      const settled = this._settleApprovalRow(ap, ap.id, ap.rpc_id || "", "error", { ok: false, text: uncertainText });
      if (settled) {
        executingApprovalsUncertain++;
        let apTool = "";
        let apArgs = {};
        if (ap.kind === "delete_file") {
          apTool = "delete_file";
          try { apArgs = JSON.parse(ap.args_json || "{}"); } catch {}
        } else if (ap.kind === "edit_verify") {
          try {
            const spec = JSON.parse(ap.args_json || "{}");
            apTool = spec.toolName || spec.name || "edit_file";
            apArgs = spec.editSummary?.files?.[0] ? { path: spec.editSummary.files[0] } : (spec.args || {});
          } catch {
            apTool = "edit_file";
          }
        }
        trackAndCancel(ap.rpc_id || "", apTool, apArgs, uncertainText, Boolean(apTool));
      }
    }

    let runningJobsUncertain = 0;
    const runningJobs = this.sql.exec("SELECT * FROM jobs WHERE status = 'running'").toArray();
    for (const job of runningJobs) {
      const settled = this._settleJobRow(job.id, "error", { ok: false, text: uncertainText }, job);
      if (settled) {
        runningJobsUncertain++;
        trackAndCancel(job.rpc_id || "", job.tool_name, { summary: job.summary }, uncertainText, true);
      }
    }

    for (const [rpcId, cancelFn] of [...this._activeBatchRuns.entries()]) {
      if (!seenRpcs.has(rpcId)) {
        seenRpcs.add(rpcId);
        if (clientSupportsCancel) inFlightRpcsCancelRequested++;
        else inFlightRpcsWithoutCancelCap++;
      }
      try {
        cancelFn(uncertainText);
      } catch {}
    }

    for (const [rpcId, entry] of [...this.pendingRpc.entries()]) {
      trackAndCancel(rpcId, entry?.toolName || "", entry?.args || {}, uncertainText, true);
    }

    for (const [apId] of this._approvalWaiters.entries()) {
      notifyApprovalWaiters(this, apId, {
        done: true,
        mcpResult: mcpText(this._automationStopMessage(), true),
      });
    }
    for (const [jobId] of this._jobWaiters.entries()) {
      notifyJobWaiters(this, jobId, {
        done: true,
        status: "error",
        mcpResult: mcpText(uncertainText, true),
      });
    }

    const activeConnId = clientConnected ? this._ensureClientConnId(clientWs) : "";
    const prevConfirmedConnId =
      alreadyStopped && typeof prev.lastOutcome?.clientConfirmedConnId === "string"
        ? prev.lastOutcome.clientConfirmedConnId
        : "";
    const keepConfirmed =
      alreadyStopped &&
      Boolean(clientConnected && clientSupportsStop && activeConnId && prevConfirmedConnId === activeConnId) &&
      typeof prev.lastOutcome?.clientConfirmedAt === "number" &&
      Number.isFinite(prev.lastOutcome.clientConfirmedAt) &&
      prev.lastOutcome.clientConfirmedAt > 0;
    const outcome = {
      pendingApprovalsCancelled: alreadyStopped
        ? Number(prev.lastOutcome?.pendingApprovalsCancelled || 0) + pendingApprovalsCancelled
        : pendingApprovalsCancelled,
      executingApprovalsUncertain: alreadyStopped
        ? Number(prev.lastOutcome?.executingApprovalsUncertain || 0) + executingApprovalsUncertain
        : executingApprovalsUncertain,
      runningJobsUncertain: alreadyStopped
        ? Number(prev.lastOutcome?.runningJobsUncertain || 0) + runningJobsUncertain
        : runningJobsUncertain,
      inFlightRpcsCancelRequested: alreadyStopped
        ? Number(prev.lastOutcome?.inFlightRpcsCancelRequested || 0) + inFlightRpcsCancelRequested
        : inFlightRpcsCancelRequested,
      inFlightRpcsWithoutCancelCap: alreadyStopped
        ? Number(prev.lastOutcome?.inFlightRpcsWithoutCancelCap || 0) + inFlightRpcsWithoutCancelCap
        : inFlightRpcsWithoutCancelCap,
      targetConnId: activeConnId,
      clientConnectedAtStop: clientConnected,
      clientSupportsStop,
      clientConfirmedAt: keepConfirmed ? Number(prev.lastOutcome.clientConfirmedAt) : null,
      clientConfirmedConnId: keepConfirmed ? prevConfirmedConnId : "",
      clientAbortedCount: keepConfirmed ? Number(prev.lastOutcome?.clientAbortedCount || 0) : 0,
      scopeNote: "仅停止由 GeminiMcpHub 管理的自动化调用；无法强杀用户自行打开的浏览器、终端或其他不受管程序。",
    };
    const finalStop = { ...nextStop, lastOutcome: outcome };
    this._setKv("automationStop", finalStop);

    if (clientConnected) {
      this._sendToClient(clientWs, {
        type: "automation_stop",
        connId: activeConnId,
        epoch: nextEpoch,
        active: true,
        stoppedAt,
        reason: finalStop.reason,
      }).catch(() => {});
      this._syncClientConfig();
    }

    this._broadcastUi(() => ({
      type: "patch",
      automationStop: finalStop,
      stdSessionProbe: false,
      mode: this._getKv("mode", DEFAULT_GATEWAY_MODE),
      approvals: this._queryApprovals(),
      jobs: this._queryJobs(),
    }));
    return { ok: true, alreadyStopped, automationStop: finalStop, summary: outcome };
  }

  async resumeAutomation({ confirm = false, expectedEpoch } = {}) {
    if (this._deleted) {
      return failRes(410, "Device deleted");
    }
    if (confirm !== true) {
      return failRes(400, "Resuming automation requires explicit confirm: true.");
    }
    if (typeof expectedEpoch !== "number" || !Number.isSafeInteger(expectedEpoch) || expectedEpoch <= 0) {
      return failRes(400, "Resuming automation requires positive safe integer expectedEpoch.");
    }
    if (!this._hydrated) await this._ensureStateHydrated();
    this._ensureKvLoaded();
    const prev = this._getAutomationStop();
    if (!prev.active) {
      return failRes(409, "Device automation is not currently stopped; stale resume confirmation ignored.");
    }
    if (!Number.isSafeInteger(prev.epoch) || prev.epoch <= 0 || prev.epoch !== expectedEpoch) {
      return failRes(409, "Stale automation stop epoch; confirmation does not match current stop lock.");
    }
    const now = Date.now();
    const nextStop = {
      active: false,
      epoch: prev.epoch + 1,
      rev: prev.rev + 1,
      stoppedAt: prev.stoppedAt,
      resumedAt: now,
      reason: "",
      lastOutcome: prev.lastOutcome,
    };
    // Always resume into readonly mode without resurrecting withdrawn approvals or old tasks.
    this._setKv("mode", "readonly");
    this._setKv("automationStop", nextStop);
    this._syncClientConfig();
    this._broadcastUi(() => ({
      type: "patch",
      mode: "readonly",
      automationStop: nextStop,
      approvals: this._queryApprovals(),
      jobs: this._queryJobs(),
    }));
    return { ok: true, alreadyActive: false, mode: "readonly", automationStop: nextStop };
  }

  async setPolicy(mode) {
    if (!this._hydrated) await this._ensureStateHydrated();
    if (mode !== "readonly" && mode !== "auto" && mode !== "bypass") {
      return failRes(400, "mode must be 'readonly', 'auto', or 'bypass'");
    }
    if (this._isAutomationStopped() && mode !== "readonly") {
      return failRes(409, "[AUTOMATION STOPPED] Cannot switch mode while automation is stopped; resume explicitly (restores readonly) first.");
    }
    const prevMode = this._getKv("mode", DEFAULT_GATEWAY_MODE);
    this._setKv("mode", mode);
    if (prevMode !== mode) revokeTaskGrant(this, "Mode changed", REVOKE_PENDING);
    this._syncClientConfig();
    this._broadcastUi(() => ({ type: "patch", mode }));
    return { ok: true, mode };
  }

  async setOcrMode(mode) {
    if (!this._hydrated) await this._ensureStateHydrated();
    if (mode !== "off" && mode !== "win_ocr") {
      return failRes(400, "ocrMode must be 'off' or 'win_ocr'");
    }
    const prevMode = this._getKv("ocrMode", "off");
    this._setKv("ocrMode", mode);
    if (prevMode !== mode) revokeTaskGrant(this, "OCR mode changed", REVOKE_PENDING);
    this._syncClientConfig();
    this._broadcastUi(() => ({ type: "patch", ocrMode: mode }));
    return { ok: true, ocrMode: mode };
  }

  async setStdSessionProbe(enabled) {
    if (this._deleted) return failRes(410, "Device deleted");
    if (!this._hydrated) await this._ensureStateHydrated();
    if (typeof enabled !== "boolean") {
      return failRes(400, "enabled must be boolean");
    }
    if (enabled && this._isAutomationStopped()) {
      return failRes(409, "[AUTOMATION STOPPED] Cannot enable standard session probe while automation is stopped.");
    }
    this._setKv("stdSessionProbe", enabled);
    if (!enabled) {
      await clearObserveOnlySessions(this);
    }
    this._broadcastUi(() => ({ type: "patch", stdSessionProbe: enabled }));
    return { ok: true, stdSessionProbe: enabled };
  }

  async setExternalServerMode(serverId, mode) {
    if (!this._hydrated) await this._ensureStateHydrated();
    return await setExternalServerModeImpl(this, serverId, mode);
  }

  async upsertExternalServer(serverId, payload = {}) {
    if (!this._hydrated) await this._ensureStateHydrated();
    return await upsertExternalServerImpl(this, serverId, payload);
  }

  async deleteExternalServer(serverId) {
    if (!this._hydrated) await this._ensureStateHydrated();
    return await deleteExternalServerImpl(this, serverId);
  }

  async reloadExternalServer(serverId = "") {
    if (!this._hydrated) await this._ensureStateHydrated();
    return await reloadExternalServerImpl(this, serverId);
  }

  async setWorkspaces(workspaces) {
    if (!this._hydrated) await this._ensureStateHydrated();
    const prevRaw = this._getKv("workspaces", null);
    const list = sanitizeWorkspaces(workspaces);
    const prevSig = prevRaw === null ? null : this._workspaceScopeSignature(prevRaw);
    const nextSig = this._workspaceScopeSignature(list);
    this._setKv("workspaces", list);
    if (prevSig === null || prevSig !== nextSig) {
      const nextVer = this._getWorkspacesVersion() + 1;
      this._invalidateMcpInstructions(nextVer);
      revokeTaskGrant(this, "Workspace changed", REVOKE_PENDING);
    }
    this._syncClientConfig();
    this._broadcastUi(() => ({ type: "patch", workspaces: list }));
    return { ok: true, workspaces: list };
  }

  async setExternalToolMode(toolName, mode) {
    if (!this._hydrated) await this._ensureStateHydrated();
    return await setExternalToolModeImpl(this, toolName, mode);
  }

  async setDomainPolicy(body) {
    if (!this._hydrated) await this._ensureStateHydrated();
    const def = this._getDefaultDomainPolicy();
    const prevPolicy = this._getEffectiveDomainPolicy();
    const nextPolicy = body && body.reset === true ? def : sanitizeDomainPolicy(body, prevPolicy);
    this._setKv("domainPolicy", nextPolicy);
    if (canonicalJson(prevPolicy) !== canonicalJson(nextPolicy)) {
      revokeTaskGrant(this, "Domain policy changed", REVOKE_PENDING);
    }
    this._syncClientConfig();
    this._broadcastUi(() => ({ type: "patch", domainPolicy: nextPolicy, defaultDomainPolicy: def }));
    return { ok: true, domainPolicy: nextPolicy, defaultDomainPolicy: def };
  }

  async pushName(name) {
    const clean = typeof name === "string" ? name.trim().slice(0, 64) : "";
    if (clean) {
      this._setKv("deviceName", clean);
      const clientWs = this._getClientSocket();
      if (clientWs) {
        const att = clientWs.deserializeAttachment() || {};
        clientWs.serializeAttachment({ ...att, deviceName: clean });
        this._syncClientConfig({ deviceName: clean });
      } else {
        this.pendingDeviceName = clean;
      }
      this._broadcastMeta();
    }
    return { ok: true };
  }

  async rollbackCheckpoint(input) {
    if (this._deleted) {
      return failRes(410, "Device deleted");
    }
    if (this._isAutomationStopped()) {
      return failRes(409, "[AUTOMATION STOPPED] Checkpoint rollback is blocked while automation is stopped.");
    }
    const isBatch = input && typeof input === "object" && !Array.isArray(input) && Array.isArray(input.checkpointIds) && input.checkpointIds.length > 0;
    const action = isBatch ? "restore_batch" : "restore";
    if (this._getKv("mode", DEFAULT_GATEWAY_MODE) === "readonly" && isMutatingFileToolCall("checkpoints", { action })) {
      return failRes(403, `[READ-ONLY LOCKED] Checkpoint ${action} modifies files and is blocked in readonly mode.`);
    }
    if (isBatch) {
      if (input.checkpointIds.length > 50) {
        return failRes(400, "Too many checkpointIds in batch (max 50)");
      }
      const cleanIds = [];
      for (const rawId of input.checkpointIds) {
        const id = typeof rawId === "string" ? rawId.trim() : "";
        if (!/^chk_[a-z0-9_-]{4,64}$/.test(id)) {
          return failRes(400, `Invalid checkpointId in batch: ${id || "(empty)"}`);
        }
        cleanIds.push(id);
      }
      const cleanBatchId = typeof input.batchId === "string" ? input.batchId.trim().slice(0, 64) : "";
      if (!this._getClientSocket()) {
        return failRes(503, "Local client is offline.");
      }
      try {
        const res = await this._callClient(
          "tool_call",
          {
            name: "checkpoints",
            args: {
              action: "restore_batch",
              checkpoint_ids: cleanIds,
              ...(cleanBatchId ? { batch_id: cleanBatchId } : {}),
            },
          },
          60000
        );
        this._recordDiffIfPresent("rollback_batch", { checkpoint_ids: cleanIds, batch_id: cleanBatchId }, res);
        const undoIds = Array.isArray(res.meta?.files)
          ? res.meta.files.map((f) => f?.checkpointId).filter(Boolean)
          : [];
        const rbStatus = res.meta?.rollbackStatus || "";
        return {
          ok: Boolean(res.ok),
          status: res.ok ? 200 : rbStatus === "conflict" ? 409 : 400,
          ...(res.ok ? {} : { error: redactSensitiveText(res.text || "Batch rollback failed") }),
          ...(rbStatus ? { rollbackStatus: rbStatus } : {}),
          ...(res.meta?.txId ? { txId: String(res.meta.txId) } : {}),
          ...(res.meta?.journalStatus ? { journalStatus: String(res.meta.journalStatus) } : {}),
          ...(res.meta?.commitState ? { commitState: String(res.meta.commitState) } : {}),
          ...(res.meta?.nextStep ? { nextStep: redactSensitiveText(String(res.meta.nextStep)) } : {}),
          ...(res.meta?.conflict ? { conflict: true } : {}),
          ...(Array.isArray(res.meta?.files) ? { files: res.meta.files } : {}),
          text: res.text,
          batchId: res.meta?.batchId || cleanBatchId,
          checkpointId: res.meta?.checkpointId || undoIds[0] || "",
          checkpointIds: undoIds,
        };
      } catch (err) {
        return failRes(500, err.message);
      }
    }

    const rawSingle = input && typeof input === "object" ? input.checkpointId : input;
    const cleanId = typeof rawSingle === "string" ? rawSingle.trim() : "";
    if (!/^chk_[a-z0-9_-]{4,64}$/.test(cleanId)) {
      return failRes(400, "Invalid checkpointId");
    }
    if (!this._getClientSocket()) {
      return failRes(503, "Local client is offline.");
    }
    try {
      const res = await this._callClient(
        "tool_call",
        { name: "checkpoints", args: { action: "restore", checkpoint_id: cleanId } },
        45000
      );
      this._recordDiffIfPresent("rollback", { checkpoint_id: cleanId }, res);
      return {
        ok: Boolean(res.ok),
        status: res.ok ? 200 : res.meta?.conflict ? 409 : 400,
        ...(res.ok ? {} : { error: redactSensitiveText(res.text || "Rollback failed") }),
        ...(res.meta?.txId ? { txId: String(res.meta.txId) } : {}),
        ...(res.meta?.journalStatus ? { journalStatus: String(res.meta.journalStatus) } : {}),
        ...(res.meta?.commitState ? { commitState: String(res.meta.commitState) } : {}),
        ...(res.meta?.nextStep ? { nextStep: redactSensitiveText(String(res.meta.nextStep)) } : {}),
        ...(res.meta?.conflict ? { conflict: true } : {}),
        text: res.text,
        checkpointId: res.meta?.checkpointId || "",
      };
    } catch (err) {
      return failRes(500, err.message);
    }
  }

  _settleApprovalRow(ap, cleanId, rpcId, status, resultObj) {
    return settleApprovalRow(this, ap, cleanId, rpcId, status, resultObj);
  }

  _recordApprovalAudit(ap, resultObj, late = false) {
    return recordApprovalAudit(this, ap, resultObj, late);
  }

  async decideApproval(id, decision, opts = {}) {
    if (!this._hydrated) await this._ensureStateHydrated();
    return await decideApprovalImpl(this, id, decision, opts);
  }

  _applyHelloSchemas(data) {
    return applyHelloSchemas(this, data);
  }

  async webSocketMessage(ws, message) {
    if (!this._hydrated) await this._ensureStateHydrated();
    return await handleWebSocketMessage(this, ws, message);
  }

  async webSocketClose(ws) {
    if (!this._hydrated) await this._ensureStateHydrated();
    return await handleWebSocketClose(this, ws);
  }

  async webSocketError(ws) {
    await this.webSocketClose(ws);
  }

  async fetch(request) {
    const url = new URL(request.url);
    const p = url.pathname;
    const json = (data, status = 200) =>
      new Response(JSON.stringify(data), { status, headers: { "Content-Type": "application/json" } });

    try {
      if (p === "/ws/client" && request.headers.get("Upgrade") === "websocket") {
        this._deleted = false;
        if (!this._hydrated) await this._ensureStateHydrated();
        this._ensureKvLoaded();
        this._ephemeralApprovals.clear();
        revokeTaskGrant(this, "Client connection replaced", REVOKE_CONN);
        await this._flushTgPersist();
        for (const old of this.ctx.getWebSockets("client")) {
          this._abortSocketRpcs(old, "Local client disconnected");
          try {
            old.close(4000, "Replaced by new connection");
          } catch {}
        }
        const pair = new WebSocketPair();
        const [clientWs, serverWs] = Object.values(pair);
        this.ctx.acceptWebSocket(serverWs, ["client"]);
        serverWs.serializeAttachment({
          role: "client",
          connId: `conn_${randomToken(8)}`,
          deviceId: request.headers.get("X-Device-Id") || "",
          deviceName: safeDecodeSeg(request.headers.get("X-Device-Name") || "") || "",
          ready: false,
          caps: [],
          connectedAt: Date.now(),
        });
        this._activateClientConnection(serverWs);
        this._broadcastMeta();
        return new Response(null, { status: 101, webSocket: clientWs });
      }

      if (p === "/ws/ui" && request.headers.get("Upgrade") === "websocket") {
        if (!this._hydrated) await this._ensureStateHydrated();
        this._ensureKvLoaded();
        const uiDeviceId = (url.searchParams.get("deviceId") || "").trim();
        if (uiDeviceId) this._uiDeviceId = uiDeviceId;
        const pair = new WebSocketPair();
        const [clientWs, serverWs] = Object.values(pair);
        this.ctx.acceptWebSocket(serverWs, ["ui"]);
        serverWs.serializeAttachment({ role: "ui", deviceId: uiDeviceId });
        serverWs.send(JSON.stringify(this._getSnapshot(true)));
        return new Response(null, { status: 101, webSocket: clientWs });
      }

      return new Response(JSON.stringify({ error: "Not found" }), {
        status: 404,
        headers: { "Content-Type": "application/json" },
      });
    } catch (err) {
      console.error("[RelayHub]", err);
      return new Response(JSON.stringify({ error: "Internal server error" }), {
        status: 500,
        headers: { "Content-Type": "application/json" },
      });
    }
  }
}
