// Web Console authentication, /ws/ui upgrade, and /api/admin/* route handler for Worker entrypoint.

import { createSessionCookie } from "./crypto.mjs";
import {
  BASE_SECURITY_HEADERS,
  checkRateLimit,
  checkSameOrigin,
  getRegistry,
  getRelay,
  getSessionSecret,
  isPlainObject,
  isValidDeviceId,
  jsonRes,
  postDoJson,
  rateLimitJsonRes,
  readJsonSafe,
  requireAdmin,
  resetRateLimit,
  safeDecode,
} from "./http-util.mjs";

const relayJsonRes = (res, okBody = res) => jsonRes(res.ok ? okBody : { error: res.error }, res.status || 200);
const crossOriginRes = () => jsonRes({ error: "Forbidden: cross-origin request" }, 403);

async function withJsonObj(request, requirePlainObj, handler) {
  const parsed = await readJsonSafe(request);
  if (!parsed.ok || (requirePlainObj && !isPlainObject(parsed.data))) {
    return jsonRes({ error: "Invalid JSON body" }, 400);
  }
  return handler(parsed.data);
}

export async function handleAdminRoutes({ request, env, url, path: p, ip }) {
  if (p === "/login" && request.method === "POST") {
    if (!checkSameOrigin(request, url)) return crossOriginRes();
    const sessionSecret = getSessionSecret(env);
    if (!sessionSecret) {
      return jsonRes({ error: "Server misconfigured: SESSION_SECRET must be set (>= 32 chars)" }, 500);
    }

    const failBucket = `auth_fail:${ip}`;
    const rl = await checkRateLimit(env, failBucket, 10, 15 * 60 * 1000, true);
    if (!rl.allowed) return rateLimitJsonRes(rl.retryAfterSec);

    return withJsonObj(request, true, async (data) => {
      const verifyRes = await postDoJson(getRegistry(env), "/admin/verify", { password: data.password });
      const { ok, pwVersion } = await verifyRes.json();
      if (!ok) {
        await checkRateLimit(env, failBucket, 10, 15 * 60 * 1000, false);
        return jsonRes({ error: "密码错误" }, 401);
      }

      await resetRateLimit(env, failBucket);
      const cookieVal = await createSessionCookie(
        { role: "admin", pwVersion, exp: Date.now() + 7 * 24 * 3600 * 1000 },
        sessionSecret
      );
      const secureFlag = url.protocol === "https:" ? "; Secure" : "";
      return jsonRes(
        { ok: true },
        200,
        {
          "Set-Cookie": `gemini_mcp_session=${encodeURIComponent(cookieVal)}; HttpOnly; SameSite=Lax; Path=/; Max-Age=604800${secureFlag}`,
        }
      );
    });
  }

  if (p === "/logout" && request.method === "POST") {
    if (!checkSameOrigin(request, url)) return crossOriginRes();
    const secureFlag = url.protocol === "https:" ? "; Secure" : "";
    return jsonRes(
      { ok: true },
      200,
      { "Set-Cookie": `gemini_mcp_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0${secureFlag}` }
    );
  }

  if (p === "/api/auth/session" && request.method === "GET") {
    const admin = await requireAdmin(request, env);
    return jsonRes({ authenticated: Boolean(admin) }, 200);
  }

  if (p === "/ws/ui" && request.headers.get("Upgrade") === "websocket") {
    if (!checkSameOrigin(request, url)) {
      return jsonRes({ error: "Forbidden: cross-origin WebSocket" }, 403);
    }
    const admin = await requireAdmin(request, env);
    if (!admin) return jsonRes({ error: "Unauthorized" }, 401);
    const deviceId = (url.searchParams.get("deviceId") || "").trim();
    if (!isValidDeviceId(deviceId)) return jsonRes({ error: "Invalid or missing deviceId" }, 400);
    return getRelay(env, deviceId).fetch(request);
  }

  if (!p.startsWith("/api/admin/")) {
    return null;
  }

  if (request.method !== "GET" && request.method !== "HEAD" && !checkSameOrigin(request, url)) {
    return crossOriginRes();
  }
  const admin = await requireAdmin(request, env);
  if (!admin) return jsonRes({ error: "Unauthorized" }, 401);
  const reg = getRegistry(env);

  if (p === "/api/admin/devices" && request.method === "GET") {
    const r = await reg.fetch("https://do/devices");
    return new Response(r.body, {
      status: r.status,
      headers: {
        "Content-Type": "application/json",
        "Cache-Control": "no-store",
        ...BASE_SECURITY_HEADERS,
      },
    });
  }

  if (p === "/api/admin/change-password" && request.method === "POST") {
    const failBucket = `auth_fail:${ip}`;
    const rl = await checkRateLimit(env, failBucket, 10, 15 * 60 * 1000, true);
    if (!rl.allowed) return rateLimitJsonRes(rl.retryAfterSec);

    return withJsonObj(request, true, async (data) => {
      const r = await postDoJson(reg, "/admin/change-password", data);
      const rText = await r.text();
      if (r.status === 403) {
        await checkRateLimit(env, failBucket, 10, 15 * 60 * 1000, false);
      }
      if (r.ok) {
        await resetRateLimit(env, failBucket);
        try {
          const devListRes = await reg.fetch("https://do/devices");
          if (devListRes.ok) {
            const { devices } = await devListRes.json();
            if (Array.isArray(devices) && devices.length) {
              await Promise.allSettled(
                devices.map((d) => (d?.device_id ? getRelay(env, d.device_id).kickUi() : null))
              );
            }
          }
        } catch {}
      }
      return new Response(rText, {
        status: r.status,
        headers: {
          "Content-Type": "application/json",
          "Cache-Control": "no-store",
          ...BASE_SECURITY_HEADERS,
        },
      });
    });
  }

  const m = p.match(/^\/api\/admin\/devices\/([^/]+)(?:\/(.*))?$/);
  if (!m) return jsonRes({ error: "Not found" }, 404);

  const deviceId = safeDecode(m[1]);
  if (!deviceId || !isValidDeviceId(deviceId)) {
    return jsonRes({ error: "Invalid deviceId" }, 400);
  }
  const sub = m[2] || "";
  if (!sub && request.method === "GET") {
    const devRes = await reg.fetch(`https://do/devices/${encodeURIComponent(deviceId)}`);
    if (!devRes.ok) return jsonRes({ error: "Device not found" }, 404);
    const { device } = await devRes.json();
    const relay = getRelay(env, deviceId);
    if (url.searchParams.get("meta") === "1") {
      const meta = await relay.getStateMeta();
      return jsonRes({ device, meta });
    }
    const state = await relay.getStateSnapshot();
    return jsonRes({ device, state });
  }
  if (sub.startsWith("commands/") && request.method === "GET") {
    const cmdId = safeDecode(sub.slice("commands/".length));
    if (!cmdId) return jsonRes({ error: "Invalid command id" }, 400);
    const command = await getRelay(env, deviceId).getCommandDetail(cmdId);
    if (!command) return jsonRes({ error: "Command not found" }, 404);
    return jsonRes({ command });
  }
  if (!sub && request.method === "PATCH") {
    return withJsonObj(request, true, async (data) => {
      const patchRes = await reg.fetch(`https://do/devices/${encodeURIComponent(deviceId)}`, {
        method: "PATCH",
        body: JSON.stringify({ name: data.name }),
        headers: { "Content-Type": "application/json" },
      });
      const patchData = await patchRes.json().catch(() => ({ error: "Rename failed" }));
      if (patchRes.ok && patchData.name) {
        await getRelay(env, deviceId).pushName(patchData.name);
      }
      return jsonRes(patchData, patchRes.status);
    });
  }
  if (!sub && request.method === "DELETE") {
    const relay = getRelay(env, deviceId);
    await relay.markDeletedAndKick();
    const del = await reg.deleteDevice(deviceId);
    if (!del.ok) {
      return jsonRes({ error: del.error || "Device not found" }, del.status || 404);
    }
    await relay.purgeAll();
    return jsonRes({ ok: true });
  }
  if (sub === "rotate-token" && request.method === "POST") {
    const rotRes = await reg.fetch(`https://do/devices/${encodeURIComponent(deviceId)}/rotate-token`, {
      method: "POST",
    });
    const rot = await rotRes.json();
    if (rotRes.ok) {
      await getRelay(env, deviceId).syncAuthMeta({
        deviceId,
        tokenEpoch: rot.tokenEpoch,
        gatewayTokenHash: rot.gatewayTokenHash,
        gatewayToken: rot.gatewayToken,
        deleted: false,
      });
    }
    return jsonRes({ deviceId: rot.deviceId, gatewayToken: rot.gatewayToken, error: rot.error }, rotRes.status);
  }
  if (sub === "pairing-code" && request.method === "POST") {
    const res = await reg.createPairingCode(deviceId);
    return jsonRes(res, res.status || 200);
  }
  if (sub === "policy" && request.method === "POST") {
    return withJsonObj(request, false, async (data) => {
      const res = await getRelay(env, deviceId).setPolicy(data?.mode);
      return relayJsonRes(res, { ok: true, mode: res.mode });
    });
  }
  if (sub === "automation-stop" && request.method === "POST") {
    const raw = await request.text();
    let reason = "";
    if (raw && raw.trim()) {
      let parsed;
      try {
        parsed = JSON.parse(raw);
      } catch {
        return jsonRes({ error: "Invalid JSON body" }, 400);
      }
      if (!isPlainObject(parsed)) {
        return jsonRes({ error: "Invalid JSON body" }, 400);
      }
      if (typeof parsed.reason === "string") reason = parsed.reason;
    }
    return relayJsonRes(await getRelay(env, deviceId).stopAllAutomation(reason));
  }
  if (sub === "automation-resume" && request.method === "POST") {
    return withJsonObj(request, true, async (data) =>
      relayJsonRes(await getRelay(env, deviceId).resumeAutomation({ confirm: data?.confirm, expectedEpoch: data?.expectedEpoch }))
    );
  }
  if (sub === "schema-mode" && request.method === "POST") {
    return withJsonObj(request, false, async (data) => {
      const res = await getRelay(env, deviceId).setSchemaMode(data?.mode);
      return relayJsonRes(res, { ok: true, schemaMode: res.schemaMode });
    });
  }
  if (sub === "ocr-mode" && request.method === "POST") {
    return withJsonObj(request, false, async (data) => {
      const res = await getRelay(env, deviceId).setOcrMode(data?.mode);
      return relayJsonRes(res, { ok: true, ocrMode: res.ocrMode });
    });
  }
  if (sub === "workspaces" && request.method === "POST") {
    return withJsonObj(request, false, async (data) =>
      jsonRes(await getRelay(env, deviceId).setWorkspaces(data?.workspaces), 200)
    );
  }
  if (sub === "external-tools" && request.method === "POST") {
    return withJsonObj(request, false, async (data) => {
      const res = await getRelay(env, deviceId).setExternalToolMode(data?.toolName, data?.mode);
      return relayJsonRes(res, {
        ok: true,
        externalToolsState: res.externalToolsState,
        externalServersState: res.externalServersState,
      });
    });
  }
  if (sub === "external-servers" && request.method === "POST") {
    return withJsonObj(request, false, async (data) => {
      const res = await getRelay(env, deviceId).setExternalServerMode(data?.serverId, data?.mode);
      return relayJsonRes(res, { ok: true, externalServersState: res.externalServersState });
    });
  }
  if (sub === "external-servers/reload" && request.method === "POST") {
    const parsed = await readJsonSafe(request);
    const srvId = parsed.ok && typeof parsed.data?.serverId === "string" ? parsed.data.serverId : "";
    return relayJsonRes(await getRelay(env, deviceId).reloadExternalServer(srvId));
  }
  if (sub.startsWith("external-servers/")) {
    const rest = sub.slice("external-servers/".length);
    if (rest.endsWith("/reload") && request.method === "POST") {
      const srvId = safeDecode(rest.slice(0, -"/reload".length));
      if (!srvId) return jsonRes({ error: "Invalid serverId" }, 400);
      return relayJsonRes(await getRelay(env, deviceId).reloadExternalServer(srvId));
    }
    if (!rest.includes("/")) {
      const srvId = safeDecode(rest);
      if (!srvId) return jsonRes({ error: "Invalid serverId" }, 400);
      if (request.method === "PUT") {
        return withJsonObj(request, true, async (data) =>
          relayJsonRes(await getRelay(env, deviceId).upsertExternalServer(srvId, data))
        );
      }
      if (request.method === "DELETE") {
        return relayJsonRes(await getRelay(env, deviceId).deleteExternalServer(srvId));
      }
    }
  }
  if (sub.startsWith("jobs/") && sub.endsWith("/cancel") && request.method === "POST") {
    const jobId = safeDecode(sub.slice("jobs/".length, -"/cancel".length));
    if (!jobId) return jsonRes({ error: "Invalid job id" }, 400);
    return relayJsonRes(await getRelay(env, deviceId).cancelJob(jobId));
  }
  if (sub === "domain-policy" && request.method === "POST") {
    return withJsonObj(request, false, async (data) =>
      jsonRes(await getRelay(env, deviceId).setDomainPolicy(data), 200)
    );
  }
  if (sub === "rollback" && request.method === "POST") {
    return withJsonObj(request, false, async (data) => {
      const payload = Array.isArray(data?.checkpointIds)
        ? { checkpointIds: data.checkpointIds, batchId: data.batchId }
        : data?.checkpointId;
      const res = await getRelay(env, deviceId).rollbackCheckpoint(payload);
      const { status: httpStatus, ...rest } = res;
      return jsonRes(rest, httpStatus || 200);
    });
  }
  if (sub === "task-grant-revoke" && request.method === "POST") {
    return withJsonObj(request, true, async (data) => {
      const gId = typeof data?.id === "string" ? data.id.trim() : "";
      if (!gId) return jsonRes({ error: "Invalid task grant id" }, 400);
      return relayJsonRes(await getRelay(env, deviceId).revokeTaskGrant(gId));
    });
  }
  if (sub === "std-session-probe" && request.method === "POST") {
    return withJsonObj(request, true, async (data) => {
      if (typeof data?.enabled !== "boolean") {
        return jsonRes({ error: "enabled must be boolean" }, 400);
      }
      const res = await getRelay(env, deviceId).setStdSessionProbe(data.enabled);
      return relayJsonRes(res, { ok: true, stdSessionProbe: res.stdSessionProbe });
    });
  }
  if (sub.startsWith("approvals/") && request.method === "POST") {
    const apId = safeDecode(sub.slice("approvals/".length));
    if (!apId) return jsonRes({ error: "Invalid approval id" }, 400);
    return withJsonObj(request, false, async (data) => {
      const rawTg = data?.taskGrant;
      if (rawTg !== undefined && typeof rawTg !== "boolean") {
        return jsonRes({ error: "taskGrant must be boolean" }, 400);
      }
      const rawPtc = data?.projectTaskConsent;
      if (rawPtc !== undefined && typeof rawPtc !== "boolean") {
        return jsonRes({ error: "projectTaskConsent must be boolean" }, 400);
      }
      const relay = getRelay(env, deviceId);
      const opts = {};
      if (rawTg !== undefined) opts.taskGrant = rawTg;
      if (rawPtc !== undefined) opts.projectTaskConsent = rawPtc;
      const res = Object.keys(opts).length
        ? await relay.decideApproval(apId, data?.decision, opts)
        : await relay.decideApproval(apId, data?.decision);
      const httpStatus = res.httpStatus || res.status;
      if (typeof httpStatus === "number") {
        const { httpStatus: _hs, status: bodyStatus, ...rest } = res;
        return jsonRes(httpStatus === 200 ? { ok: true, status: bodyStatus, ...rest } : rest, httpStatus);
      }
      return jsonRes(res, 200);
    });
  }
  return jsonRes({ error: "Not found" }, 404);
}
