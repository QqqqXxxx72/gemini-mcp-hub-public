// Shared HTTP utility helpers for Worker entrypoint and admin routes.

import { parseCookies, verifySessionToken } from "./crypto.mjs";

export const DEVICE_ID_RE = /^[a-zA-Z0-9_-]{4,64}$/;

export const BASE_SECURITY_HEADERS = {
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
};

export function jsonRes(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...BASE_SECURITY_HEADERS,
      ...extraHeaders,
    },
  });
}

export function getRegistry(env) {
  return env.REGISTRY_HUB.get(env.REGISTRY_HUB.idFromName("global"));
}

export function getRelay(env, deviceId) {
  return env.RELAY_HUB.get(env.RELAY_HUB.idFromName(deviceId));
}

export function getSessionSecret(env) {
  const s = env?.SESSION_SECRET;
  return typeof s === "string" && s.length >= 32 ? s : null;
}

export function isValidDeviceId(id) {
  return typeof id === "string" && DEVICE_ID_RE.test(id);
}

export function safeDecode(str) {
  try {
    return decodeURIComponent(str);
  } catch {
    return null;
  }
}

export { safeDecode as safeDecodeSeg };

export const failRes = (status, error) => ({ ok: false, status, error });
export const mcpText = (text, isError = false) => ({ content: [{ type: "text", text }], isError });

export function isPlainObject(value) {
  return Boolean(value && typeof value === "object" && !Array.isArray(value));
}

export function postDoJson(stub, path, body) {
  return stub.fetch(`https://do${path}`, {
    method: "POST",
    body: JSON.stringify(body),
    headers: { "Content-Type": "application/json" },
  });
}

export async function readJsonSafe(request) {
  try {
    const text = await request.text();
    if (!text.trim()) return { ok: false, data: null };
    return { ok: true, data: JSON.parse(text) };
  } catch {
    return { ok: false, data: null };
  }
}

export function checkSameOrigin(request, url) {
  const origin = request.headers.get("Origin");
  if (origin) return origin === url.origin;
  const secFetch = request.headers.get("Sec-Fetch-Site");
  if (secFetch && secFetch !== "same-origin" && secFetch !== "none") return false;
  if (!secFetch) {
    const referer = request.headers.get("Referer");
    if (referer) {
      try {
        return new URL(referer).origin === url.origin;
      } catch {
        return false;
      }
    }
  }
  return true;
}

export function getClientIp(request) {
  const cf = request.headers.get("CF-Connecting-IP");
  if (cf) return cf.trim();
  const xff = request.headers.get("X-Forwarded-For");
  if (xff) return xff.split(",")[0].trim() || "local";
  return "local";
}

export async function checkRateLimit(env, bucket, limit, windowMs, peekOnly = false) {
  return await getRegistry(env).checkRateLimitRpc(bucket, limit, windowMs, peekOnly);
}

export async function resetRateLimit(env, bucket) {
  await getRegistry(env).resetRateLimitRpc(bucket);
}

export function rateLimitJsonRes(retryAfterSec = 60, extraHeaders = {}) {
  return jsonRes(
    { error: "Too many requests, please try again later" },
    429,
    { "Retry-After": String(retryAfterSec), ...extraHeaders }
  );
}

export async function requireAdmin(request, env) {
  const secret = getSessionSecret(env);
  if (!secret) return null;
  const cookies = parseCookies(request.headers.get("Cookie"));
  const token = cookies.gemini_mcp_session;
  const payload = await verifySessionToken(token, secret);
  if (!payload) return null;
  const { pwVersion } = await getRegistry(env).getAdminPwVersion();
  if (payload.pwVersion !== pwVersion) return null;
  return payload;
}
