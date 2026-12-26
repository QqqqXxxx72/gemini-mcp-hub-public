// Main Cloudflare Worker entrypoint:
// Routes OAuth 2.1, MCP Streamable HTTP, Web Console, /ws/client, and /ws/ui.

import {
  MCP_PROTOCOL_VERSION,
  SUPPORTED_MCP_PROTOCOL_VERSIONS,
  builtinSchemas,
  jsonRpcErr,
  jsonRpcOk,
} from "../shared/protocol.mjs";
import { timingSafeEqualStr, verifyStatelessAccessToken } from "./crypto.mjs";
import { handleAdminRoutes } from "./admin-routes.mjs";
import {
  BASE_SECURITY_HEADERS,
  checkRateLimit,
  checkSameOrigin,
  getClientIp,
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
import { RegistryHub } from "./registry-do.mjs";
import { RelayHub } from "./relay-do.mjs";
import { FAVICON_SVG } from "./ui-styles.mjs";
import { renderOAuthPage } from "./ui-oauth.mjs";

export { RegistryHub, RelayHub };

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, HEAD, DELETE, OPTIONS",
  "Access-Control-Allow-Headers":
    "Content-Type, Authorization, X-Gateway-Token, Mcp-Session-Id, MCP-Protocol-Version, Accept, X-MCP-Schema-Mode, X-MCP-Escalate-Ms, X-MCP-Task",
  "Access-Control-Expose-Headers": "Mcp-Session-Id",
};

function htmlRes(html, status = 200) {
  return new Response(html, {
    status,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "X-Frame-Options": "DENY",
      "Content-Security-Policy": "default-src 'self'; script-src 'none'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'",
      "Cache-Control": "no-store",
      ...BASE_SECURITY_HEADERS,
      "Referrer-Policy": "same-origin",
    },
  });
}

function oauthRedirectRes(location) {
  return new Response(null, {
    status: 302,
    headers: {
      Location: location,
      "Cache-Control": "no-store",
      ...BASE_SECURITY_HEADERS,
    },
  });
}

function finalizeResponse(res, isHttps) {
  if (!isHttps || !res || res.status === 101 || res.webSocket) return res;
  if (res.headers.has("Strict-Transport-Security")) return res;
  const headers = new Headers(res.headers);
  headers.set("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  return new Response(res.body, {
    status: res.status,
    statusText: res.statusText,
    headers,
  });
}

function extractMcpToken(request) {
  const auth = request.headers.get("Authorization") || "";
  if (/^Bearer\s+/i.test(auth)) return auth.replace(/^Bearer\s+/i, "").trim();
  return (request.headers.get("X-Gateway-Token") || "").trim();
}

function safeHost(uriStr) {
  try {
    return new URL(String(uriStr || "")).host || "";
  } catch {
    return "";
  }
}

function logOAuthEvent(stage, fields = {}) {
  console.log(JSON.stringify({ tag: "oauth_diag", stage, ...fields }));
}

const oauthHtmlRes = (props, status = 200) => htmlRes(renderOAuthPage(props), status);
const corsNoContent = () => new Response(null, { status: 204, headers: { ...CORS_HEADERS, ...BASE_SECURITY_HEADERS } });

async function handleRequest(request, env, url) {
    const p = url.pathname;
    const origin = url.origin;
    const ip = getClientIp(request);

    if (p === "/health") {
      return jsonRes({ ok: true, time: new Date().toISOString() });
    }

    if (p === "/favicon.ico" && (request.method === "GET" || request.method === "HEAD")) {
      return new Response(request.method === "HEAD" ? null : FAVICON_SVG, {
        status: 200,
        headers: {
          "Content-Type": "image/svg+xml; charset=utf-8",
          "Cache-Control": "public, max-age=86400",
          "Content-Security-Policy": "default-src 'none'; sandbox",
          ...BASE_SECURITY_HEADERS,
        },
      });
    }

    // ---- 1. OAuth 2.1 Discovery Endpoints ----
    if (p === "/.well-known/oauth-protected-resource" || p.startsWith("/.well-known/oauth-protected-resource/")) {
      const resourcePath = p.slice("/.well-known/oauth-protected-resource".length) || "";
      return jsonRes(
        {
          resource: resourcePath && resourcePath !== "/" ? `${origin}${resourcePath}` : `${origin}/mcp`,
          authorization_servers: [origin],
          bearer_methods_supported: ["header"],
          scopes_supported: ["mcp:tools", "mcp:resources"],
        },
        200,
        CORS_HEADERS
      );
    }

    if (
      p === "/.well-known/oauth-authorization-server" ||
      p.startsWith("/.well-known/oauth-authorization-server/") ||
      p === "/.well-known/openid-configuration" ||
      p.startsWith("/.well-known/openid-configuration/")
    ) {
      return jsonRes(
        {
          issuer: origin,
          authorization_endpoint: `${origin}/oauth/authorize`,
          token_endpoint: `${origin}/oauth/token`,
          registration_endpoint: `${origin}/oauth/register`,
          response_types_supported: ["code"],
          grant_types_supported: ["authorization_code", "refresh_token", "client_credentials"],
          code_challenge_methods_supported: ["S256"],
          token_endpoint_auth_methods_supported: ["client_secret_post", "client_secret_basic", "none"],
          authorization_response_iss_parameter_supported: true,
          scopes_supported: ["mcp:tools", "mcp:resources"],
        },
        200,
        CORS_HEADERS
      );
    }

    if (p === "/oauth/register") {
      if (request.method === "OPTIONS") {
        return corsNoContent();
      }
      if (request.method === "POST") {
        const rl = await checkRateLimit(env, `dcr:${ip}`, 20, 15 * 60 * 1000, false);
        if (!rl.allowed) return rateLimitJsonRes(rl.retryAfterSec, CORS_HEADERS);

        const parsed = await readJsonSafe(request);
        if (!parsed.ok || !isPlainObject(parsed.data)) {
          return jsonRes({ error: "invalid_client_metadata", error_description: "Invalid JSON body" }, 400, CORS_HEADERS);
        }
        const res = await postDoJson(getRegistry(env), "/oauth/register", parsed.data);
        const resText = await res.text();
        let resErr = null;
        if (!res.ok) {
          try {
            resErr = JSON.parse(resText)?.error || "register_error";
          } catch {
            resErr = "register_error";
          }
        }
        logOAuthEvent("register", {
          status: res.status,
          auth_method: parsed.data.token_endpoint_auth_method || "none",
          redirect_count: Array.isArray(parsed.data.redirect_uris) ? parsed.data.redirect_uris.length : 0,
          error: resErr,
        });
        return new Response(resText, {
          status: res.status,
          headers: {
            "Content-Type": "application/json",
            "Cache-Control": "no-store",
            ...BASE_SECURITY_HEADERS,
            ...CORS_HEADERS,
          },
        });
      }
    }

    if (p === "/oauth/authorize") {
      const reg = getRegistry(env);
      if (request.method === "GET") {
        const q = url.searchParams;
        const clientId = q.get("client_id") || "";
        const redirectUri = q.get("redirect_uri") || "";
        const state = q.get("state") || "";
        const codeChallenge = q.get("code_challenge") || "";
        const codeChallengeMethod = q.get("code_challenge_method") || "";
        const scope = q.get("scope") || "mcp:tools mcp:resources";

        let deviceId = q.get("device_id") || "";
        const resource = q.get("resource") || "";
        if (!deviceId && resource.includes("/mcp/")) {
          deviceId = resource.split("/mcp/")[1].split(/[/?#]/)[0];
        }
        if (deviceId && !isValidDeviceId(deviceId)) {
          deviceId = "";
        }

        const valRes = await postDoJson(reg, "/oauth/validate-authorize", {
          client_id: clientId,
          redirect_uri: redirectUri,
          code_challenge: codeChallenge,
          code_challenge_method: codeChallengeMethod,
        });
        if (!valRes.ok) {
          const valErr = await valRes.json();
          logOAuthEvent("authorize_get", {
            status: 400,
            has_pkce: Boolean(codeChallenge),
            pkce_method: codeChallengeMethod || "",
            has_device_id: Boolean(deviceId),
            redirect_host: safeHost(redirectUri),
            error: valErr.error || "invalid_request",
          });
          return oauthHtmlRes(
            { fatalError: valErr.error_description || valErr.error || "无效的 OAuth 授权请求。" },
            400
          );
        }

        const secFetchSite = request.headers.get("Sec-Fetch-Site") || "";
        const hasReferer = Boolean(request.headers.get("Referer"));
        const redirectHost = safeHost(redirectUri);
        const popupWarning =
          secFetchSite === "none" &&
          (redirectHost === "googleusercontent.com" ||
            redirectHost.endsWith(".googleusercontent.com") ||
            redirectHost === "vertexaisearch.cloud.google.com");

        logOAuthEvent("authorize_get", {
          status: 200,
          has_pkce: Boolean(codeChallenge),
          pkce_method: codeChallengeMethod || "",
          has_device_id: Boolean(deviceId),
          redirect_host: redirectHost,
          sec_fetch_site: secFetchSite,
          has_referer: hasReferer,
          error: null,
        });

        return oauthHtmlRes({
          clientId,
          deviceId,
          redirectUri,
          state,
          codeChallenge,
          codeChallengeMethod,
          scope,
          popupWarning,
        });
      }

      if (request.method === "POST") {
        if (!checkSameOrigin(request, url)) {
          return oauthHtmlRes({ fatalError: "拒绝跨站授权提交。" }, 403);
        }
        let form;
        try {
          form = await request.formData();
        } catch {
          return oauthHtmlRes({ fatalError: "无效的表单请求。" }, 400);
        }
        const decision = form.get("decision");
        const clientId = String(form.get("client_id") || "");
        const deviceId = String(form.get("device_id") || "").trim();
        const redirectUri = String(form.get("redirect_uri") || "");
        const state = String(form.get("state") || "");
        const codeChallenge = String(form.get("code_challenge") || "");
        const codeChallengeMethod = String(form.get("code_challenge_method") || "");
        const scope = String(form.get("scope") || "mcp:tools mcp:resources");
        const secret = String(form.get("secret") || "");
        const pageCtx = { clientId, deviceId, redirectUri, state, codeChallenge, codeChallengeMethod, scope };

        // Validate client_id, registered redirect_uri, and PKCE before any redirect (including deny)
        const valRes = await postDoJson(reg, "/oauth/validate-authorize", {
          client_id: clientId,
          redirect_uri: redirectUri,
          code_challenge: codeChallenge,
          code_challenge_method: codeChallengeMethod,
        });
        if (!valRes.ok) {
          const valErr = await valRes.json();
          logOAuthEvent("authorize_post", {
            status: 400,
            decision: String(decision || ""),
            has_pkce: Boolean(codeChallenge),
            redirect_host: safeHost(redirectUri),
            error: valErr.error || "invalid_request",
          });
          return oauthHtmlRes(
            { fatalError: valErr.error_description || valErr.error || "无效的 OAuth 授权请求。" },
            400
          );
        }

        if (decision === "deny") {
          const redir = new URL(redirectUri);
          redir.searchParams.set("error", "access_denied");
          if (state) redir.searchParams.set("state", state);
          redir.searchParams.set("iss", origin);
          logOAuthEvent("authorize_post", {
            status: 302,
            decision: "deny",
            has_pkce: Boolean(codeChallenge),
            redirect_host: safeHost(redirectUri),
            error: "access_denied",
          });
          return oauthRedirectRes(redir.toString());
        }

        const failBucket = `oauth_fail:${ip}`;
        const rl = await checkRateLimit(env, failBucket, 10, 15 * 60 * 1000, true);
        if (!rl.allowed) {
          return oauthHtmlRes(
            { ...pageCtx, error: `尝试次数过多，请在 ${rl.retryAfterSec} 秒后重试。` },
            429
          );
        }
        const failAuth = async () => {
          await checkRateLimit(env, failBucket, 10, 15 * 60 * 1000, false);
          return oauthHtmlRes({ ...pageCtx, error: "设备 ID 无效或认证凭据错误，请核对后重试。" }, 403);
        };

        if (!isValidDeviceId(deviceId)) return await failAuth();

        const devRes = await reg.fetch(`https://do/devices/${encodeURIComponent(deviceId)}`);
        if (!devRes.ok) return await failAuth();

        // Accept device gatewayToken, 2-min one-time pairing code, OR admin password
        const gwCheck = await reg.verifyGatewayToken(deviceId, secret);
        let authorized = Boolean(gwCheck?.valid);
        if (!authorized) {
          const pairRes = await reg.consumePairingCode(deviceId, secret);
          if (pairRes?.ok) authorized = true;
        }
        if (!authorized) {
          const admRes = await postDoJson(reg, "/admin/verify", { password: secret });
          const adm = await admRes.json();
          if (adm.ok) authorized = true;
        }

        if (!authorized) return await failAuth();

        await resetRateLimit(env, failBucket);

        const codeRes = await postDoJson(reg, "/oauth/code", {
          client_id: clientId,
          device_id: deviceId,
          redirect_uri: redirectUri,
          code_challenge: codeChallenge,
          code_challenge_method: codeChallengeMethod,
          scope,
        });
        if (!codeRes.ok) {
          const codeErr = await codeRes.json();
          return oauthHtmlRes(
            { fatalError: codeErr.error_description || codeErr.error || "无法生成授权码。" },
            400
          );
        }
        const { code } = await codeRes.json();
        const redir = new URL(redirectUri);
        redir.searchParams.set("code", code);
        if (state) redir.searchParams.set("state", state);
        redir.searchParams.set("iss", origin);
        logOAuthEvent("authorize_post", {
          status: 302,
          decision: "approve",
          has_pkce: Boolean(codeChallenge),
          redirect_host: safeHost(redirectUri),
          error: null,
        });
        return oauthRedirectRes(redir.toString());
      }
    }

    if (p === "/oauth/token") {
      if (request.method === "OPTIONS") {
        return corsNoContent();
      }
      if (request.method === "POST") {
        const tokenFailBucket = `oauth_token_fail:${ip}`;
        const rl = await checkRateLimit(env, tokenFailBucket, 30, 15 * 60 * 1000, true);
        if (!rl.allowed) {
          return jsonRes(
            { error: "too_many_requests", error_description: "Too many failed token attempts" },
            429,
            { "Retry-After": String(rl.retryAfterSec), "Cache-Control": "no-store", ...CORS_HEADERS }
          );
        }
        const ct = request.headers.get("Content-Type") || "";
        let payload = {};
        if (ct.includes("application/json")) {
          const parsed = await readJsonSafe(request);
          if (!parsed.ok || !isPlainObject(parsed.data)) {
            await checkRateLimit(env, tokenFailBucket, 30, 15 * 60 * 1000, false);
            return jsonRes({ error: "invalid_request", error_description: "Invalid JSON body" }, 400, CORS_HEADERS);
          }
          payload = parsed.data;
        } else {
          const text = await request.text();
          payload = Object.fromEntries(new URLSearchParams(text).entries());
        }
        // Support HTTP Basic client credentials (client_secret_basic)
        const basicMatch = (request.headers.get("Authorization") || "").match(/^Basic\s+(.+)$/i);
        if (basicMatch && basicMatch[1]) {
          try {
            const decoded = atob(basicMatch[1]);
            const idx = decoded.indexOf(":");
            if (idx >= 0) {
              if (!payload.client_id) payload.client_id = decodeURIComponent(decoded.slice(0, idx));
              if (!payload.client_secret) payload.client_secret = decodeURIComponent(decoded.slice(idx + 1));
            }
          } catch {}
        }
        const res = await postDoJson(getRegistry(env), "/oauth/exchange", payload);
        if (res.status === 400 || res.status === 401) {
          await checkRateLimit(env, tokenFailBucket, 30, 15 * 60 * 1000, false);
        }
        const resText = await res.text();
        let resErr = null;
        if (!res.ok) {
          try {
            resErr = JSON.parse(resText)?.error || "token_error";
          } catch {
            resErr = "token_error";
          }
        }
        logOAuthEvent("token", {
          status: res.status,
          grant_type: String(payload.grant_type || ""),
          has_client_secret: Boolean(payload.client_secret),
          has_code_verifier: Boolean(payload.code_verifier),
          redirect_host: safeHost(payload.redirect_uri),
          error: resErr,
        });
        return new Response(resText, {
          status: res.status,
          headers: {
            "Content-Type": "application/json",
            "Cache-Control": "no-store",
            ...BASE_SECURITY_HEADERS,
            ...CORS_HEADERS,
          },
        });
      }
    }

    // ---- 2. MCP Streamable HTTP (/mcp/:deviceId) ----
    if (p.startsWith("/mcp/")) {
      const rawDeviceId = p.slice("/mcp/".length).split("/")[0];
      const deviceId = safeDecode(rawDeviceId);
      if (!deviceId) return jsonRes({ error: "Missing deviceId" }, 404, CORS_HEADERS);

      if (request.method === "OPTIONS") {
        return corsNoContent();
      }

      if (!isValidDeviceId(deviceId)) {
        return jsonRes({ error: "Invalid deviceId" }, 400, CORS_HEADERS);
      }

      const token = extractMcpToken(request);
      let authCtx = { type: "none" };
      if (token) {
        if (token.startsWith("gmcp_at_v2.")) {
          const secret = getSessionSecret(env);
          const payload = secret ? await verifyStatelessAccessToken(token, secret) : null;
          authCtx = { type: "v2", payload };
        } else {
          authCtx = { type: "gateway_token_or_legacy", token };
        }
      }

      const relay = getRelay(env, deviceId);
      const auth = await relay.verifyMcpRequest(deviceId, authCtx, ip);
      if (auth.rateLimited) {
        return rateLimitJsonRes(auth.retryAfterSec, CORS_HEADERS);
      }
      if (!auth.valid) {
        return jsonRes(
          { error: "unauthorized" },
          401,
          {
            ...CORS_HEADERS,
            "WWW-Authenticate": `Bearer resource_metadata="${origin}/.well-known/oauth-protected-resource/mcp/${deviceId}"`,
          }
        );
      }

      if (request.method === "HEAD") return new Response(null, { status: 200, headers: { ...CORS_HEADERS, ...BASE_SECURITY_HEADERS } });
      if (request.method === "DELETE") {
        const sid = (request.headers.get("Mcp-Session-Id") || "").trim();
        if (sid && auth.authFp) await relay.endTaskSession(sid, auth.authFp);
        return jsonRes({ ok: true }, 200, CORS_HEADERS);
      }
      if (request.method === "GET") {
        return jsonRes({ error: "Method Not Allowed (use POST)" }, 405, CORS_HEADERS);
      }
      if (request.method !== "POST") {
        return jsonRes({ error: "Method Not Allowed" }, 405, CORS_HEADERS);
      }

      const parsedRpc = await readJsonSafe(request);
      if (!parsedRpc.ok) {
        return jsonRes(jsonRpcErr(null, -32700, "Parse error"), 400, CORS_HEADERS);
      }
      const rpc = parsedRpc.data;
      if (!isPlainObject(rpc)) {
        return jsonRes(jsonRpcErr(null, -32600, "Invalid Request"), 400, CORS_HEADERS);
      }

      const { id, method, params = {} } = rpc;
      if (id === undefined && String(method || "").startsWith("notifications/")) {
        return new Response(null, { status: 202, headers: { ...CORS_HEADERS, ...BASE_SECURITY_HEADERS } });
      }
      if (method === "ping") {
        return jsonRes(jsonRpcOk(id ?? null, {}), 200, CORS_HEADERS);
      }
      if (method === "initialize") {
        const reqVer = typeof params?.protocolVersion === "string" ? params.protocolVersion.trim() : "";
        const negotiatedVersion = SUPPORTED_MCP_PROTOCOL_VERSIONS.includes(reqVer)
          ? reqVer
          : MCP_PROTOCOL_VERSION;
        let instructions = "";
        try {
          instructions = await relay.mcpInstructions();
        } catch {}
        let initHeaders = CORS_HEADERS;
        const wantsExplicitTask = (request.headers.get("X-MCP-Task") || "").trim() === "new";
        if (auth.authFp && (wantsExplicitTask || auth.stdSessionProbe === true)) {
          try {
            const sid = wantsExplicitTask
              ? await relay.issueTaskSession(deviceId, auth.authFp)
              : await relay.issueTaskSession(deviceId, auth.authFp, { grantEligible: false });
            if (sid) initHeaders = { ...CORS_HEADERS, "Mcp-Session-Id": sid };
          } catch {}
        }
        return jsonRes(
          jsonRpcOk(id, {
            protocolVersion: negotiatedVersion,
            capabilities: { tools: {} },
            serverInfo: { name: "GeminiMcpHub", version: "1.0.0" },
            ...(instructions ? { instructions } : {}),
          }),
          200,
          initHeaders
        );
      }
      if (method === "tools/list") {
        const modeOverride = (request.headers.get("X-MCP-Schema-Mode") || url.searchParams.get("schemaMode") || "")
          .trim()
          .toLowerCase();
        try {
          const data = await relay.mcpTools(modeOverride);
          if (Array.isArray(data?.tools)) {
            return jsonRes(jsonRpcOk(id, { tools: data.tools }), 200, CORS_HEADERS);
          }
        } catch {}
        return jsonRes(jsonRpcOk(id, { tools: builtinSchemas(modeOverride) }), 200, CORS_HEADERS);
      }
      if (method === "tools/call") {
        if (!params || typeof params !== "object" || typeof params.name !== "string" || !params.name.trim()) {
          return jsonRes(jsonRpcErr(id ?? null, -32602, "Invalid params: tool name is required"), 200, CORS_HEADERS);
        }
        try {
          const callArgs = params.arguments && typeof params.arguments === "object" ? params.arguments : {};
          const rawEsc = Number(request.headers.get("X-MCP-Escalate-Ms") || "");
          const escalateMs = Number.isFinite(rawEsc) && rawEsc > 0 ? Math.max(1000, Math.min(rawEsc, 55000)) : undefined;
          const taskSessionId = (request.headers.get("Mcp-Session-Id") || "").trim();
          const callOpts = {
            ...(escalateMs !== undefined ? { escalateMs } : {}),
            ...(taskSessionId && auth.authFp ? { taskSessionId, authFp: auth.authFp } : {}),
          };
          const result = await relay.mcpCall(params.name, callArgs, callOpts);

          const acceptHdr = (request.headers.get("Accept") || "").toLowerCase();
          const wantsSse = acceptHdr.includes("text/event-stream");
          let pendingApprovalId = "";
          if (wantsSse && !callArgs.approval_id && !result?.isError) {
            const firstTxt = result?.content?.[0]?.text;
            if (typeof firstTxt === "string" && firstTxt.startsWith("{")) {
              try {
                const parsed = JSON.parse(firstTxt);
                if (parsed?.status === "APPROVAL_REQUIRED" && parsed?.approval_id) {
                  pendingApprovalId = String(parsed.approval_id);
                }
              } catch {}
            }
          }

          if (pendingApprovalId) {
            const enc = new TextEncoder();
            const progressToken = params?._meta?.progressToken ?? pendingApprovalId;
            const stream = new ReadableStream({
              start(controller) {
                let closed = false;
                let kaTimer = null;
                let step = 0;
                const pushSse = (payload) => {
                  if (closed) return;
                  try {
                    controller.enqueue(enc.encode(`event: message\ndata: ${JSON.stringify(payload)}\n\n`));
                  } catch {
                    closed = true;
                  }
                };
                this._cancel = () => {
                  closed = true;
                  if (kaTimer) clearInterval(kaTimer);
                };
                pushSse({
                  jsonrpc: "2.0",
                  method: "notifications/progress",
                  params: {
                    progressToken,
                    progress: step++,
                    message: `Awaiting Web Console approval (${pendingApprovalId})...`,
                  },
                });
                kaTimer = setInterval(() => {
                  pushSse({
                    jsonrpc: "2.0",
                    method: "notifications/progress",
                    params: {
                      progressToken,
                      progress: step++,
                      message: `Still waiting for approval (${pendingApprovalId})...`,
                    },
                  });
                }, 5000);
                relay
                  .waitForApprovalResult(pendingApprovalId, 25000)
                  .then((waited) => {
                    clearInterval(kaTimer);
                    const finalRes = waited?.done && waited?.mcpResult ? waited.mcpResult : result;
                    pushSse(jsonRpcOk(id, finalRes));
                    if (!closed) {
                      closed = true;
                      try {
                        controller.close();
                      } catch {}
                    }
                  })
                  .catch(() => {
                    clearInterval(kaTimer);
                    pushSse(jsonRpcOk(id, result));
                    if (!closed) {
                      closed = true;
                      try {
                        controller.close();
                      } catch {}
                    }
                  });
              },
              cancel() {
                this._cancel?.();
              },
            });
            return new Response(stream, {
              status: 200,
              headers: {
                "Content-Type": "text/event-stream; charset=utf-8",
                "Cache-Control": "no-cache, no-store",
                ...BASE_SECURITY_HEADERS,
                ...CORS_HEADERS,
              },
            });
          }

          return jsonRes(jsonRpcOk(id, result), 200, CORS_HEADERS);
        } catch {
          return jsonRes(jsonRpcErr(id ?? null, -32603, "Relay error"), 200, CORS_HEADERS);
        }
      }
      return jsonRes(jsonRpcErr(id, -32601, `Method not found: ${method}`), 200, CORS_HEADERS);
    }

    // ---- 3. Local Client Registration & WebSocket Tunnel ----
    const verifyClientToken = async () => {
      const bucket = `client_fail:${ip}`;
      const rl = await checkRateLimit(env, bucket, 20, 15 * 60 * 1000, true);
      if (!rl.allowed) return { bucket, errorRes: rateLimitJsonRes(rl.retryAfterSec) };
      const tok = request.headers.get("X-Client-Token") || "";
      if (!env.CLIENT_TOKEN || !(await timingSafeEqualStr(tok, env.CLIENT_TOKEN))) {
        await checkRateLimit(env, bucket, 20, 15 * 60 * 1000, false);
        return { bucket, errorRes: jsonRes({ error: "Invalid client token" }, 401) };
      }
      return { bucket, errorRes: null };
    };

    if (p === "/api/client/register" && request.method === "POST") {
      const { bucket: clientFailBucket, errorRes } = await verifyClientToken();
      if (errorRes) return errorRes;

      const parsed = await readJsonSafe(request);
      if (!parsed.ok || !isPlainObject(parsed.data)) {
        return jsonRes({ error: "Invalid JSON body" }, 400);
      }
      if (parsed.data.deviceId && !isValidDeviceId(String(parsed.data.deviceId).trim())) {
        return jsonRes({ error: "Invalid deviceId format" }, 400);
      }

      const regRes = await postDoJson(getRegistry(env), "/devices/register", parsed.data);
      const dev = await regRes.json();
      if (!regRes.ok) {
        if (regRes.status === 403 || regRes.status === 401) {
          await checkRateLimit(env, clientFailBucket, 20, 15 * 60 * 1000, false);
        }
        return jsonRes(dev, regRes.status);
      }

      if (dev.deviceId) {
        await getRelay(env, dev.deviceId).syncAuthMeta({
          deviceId: dev.deviceId,
          tokenEpoch: dev.tokenEpoch,
          gatewayTokenHash: dev.gatewayTokenHash,
          deviceSecretHash: dev.deviceSecretHash,
          deviceName: dev.name,
          deleted: false,
        });
      }

      const wsProto = url.protocol === "https:" ? "wss:" : "ws:";
      return jsonRes({
        deviceId: dev.deviceId,
        name: dev.name,
        ...(dev.gatewayToken ? { gatewayToken: dev.gatewayToken } : {}),
        ...(dev.deviceSecret ? { deviceSecret: dev.deviceSecret } : {}),
        ...(dev.hasGatewayToken !== undefined ? { hasGatewayToken: dev.hasGatewayToken } : {}),
        mcpUrl: `${origin}/mcp/${dev.deviceId}`,
        wsUrl: `${wsProto}//${url.host}/ws/client`,
      });
    }

    if (p === "/ws/client" && request.headers.get("Upgrade") === "websocket") {
      const { bucket: clientFailBucket, errorRes } = await verifyClientToken();
      if (errorRes) return errorRes;
      const deviceId = (request.headers.get("X-Device-Id") || "").trim();
      const deviceSecret = request.headers.get("X-Device-Secret") || "";
      if (!isValidDeviceId(deviceId)) return jsonRes({ error: "Invalid or missing X-Device-Id" }, 400);
      if (!deviceSecret) return jsonRes({ error: "Missing X-Device-Secret" }, 401);

      const verRes = await postDoJson(getRegistry(env), "/devices/verify-client", {
        deviceId,
        deviceSecret,
        name: request.headers.get("X-Device-Name") || "",
      });
      if (!verRes.ok) {
        await checkRateLimit(env, clientFailBucket, 20, 15 * 60 * 1000, false);
        const errBody = await verRes.json().catch(() => ({ error: "Device verification failed" }));
        return jsonRes(errBody, verRes.status === 404 ? 403 : verRes.status);
      }
      const verData = await verRes.json();

      const relay = getRelay(env, deviceId);
      await relay.syncAuthMeta({
        deviceId,
        tokenEpoch: verData.tokenEpoch,
        gatewayTokenHash: verData.gatewayTokenHash,
        deviceSecretHash: verData.deviceSecretHash,
        deviceName: verData.name,
        deleted: false,
      });

      return relay.fetch(request);
    }

    // ---- 4. Web Console & Admin API ----
    if (p === "/" && request.method === "GET" && env.ASSETS) {
      return env.ASSETS.fetch(request);
    }

    const adminRes = await handleAdminRoutes({ request, env, url, path: p, ip });
    if (adminRes) return adminRes;

    return jsonRes({ error: "Not found" }, 404);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const res = await handleRequest(request, env, url);
    return finalizeResponse(res, url.protocol === "https:");
  },
};
