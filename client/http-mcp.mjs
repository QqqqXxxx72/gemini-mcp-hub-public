// Lazy-loaded Streamable HTTP & Legacy SSE MCP client transport (zero external dependencies).

import { expandTemplateStr } from "./mcp-util.mjs";
import { redactSensitiveText } from "../shared/sensitive.mjs";

const MAX_TOOLS_PAGES = 20;
const DEFAULT_START_TIMEOUT_MS = 30000;
export const MAX_HTTP_RESPONSE_BYTES = 4 * 1024 * 1024;
export const MAX_HTTP_ERROR_BYTES = 64 * 1024;
export const MAX_SSE_EVENT_BYTES = 4 * 1024 * 1024;

function resolvePositiveByteLimit(raw, fallback) {
  const n = Number(raw);
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : fallback;
}

function remainingMsFromDeadline(deadlineAt, serverId, label) {
  const rem = deadlineAt - Date.now();
  if (rem <= 0) {
    throw new Error(`MCP server '${serverId}' ${label} timed out`);
  }
  return Math.max(1, rem);
}

async function readBoundedText(res, maxBytes, { serverId, label = "response body", allowTruncate = false } = {}) {
  if (!res.body) {
    const txt = await res.text().catch(() => "");
    const byteLen = Buffer.byteLength(txt, "utf-8");
    if (byteLen <= maxBytes) {
      return { text: txt, truncated: false, bytesRead: byteLen };
    }
    if (!allowTruncate) {
      throw new Error(`MCP server '${serverId}' ${label} exceeded ${maxBytes}-byte limit (${byteLen} bytes)`);
    }
    const sliced = Buffer.from(txt, "utf-8").subarray(0, maxBytes);
    const dec = new TextDecoder("utf-8", { fatal: false });
    return { text: dec.decode(sliced, { stream: true }), truncated: true, bytesRead: byteLen };
  }

  const reader = res.body.getReader();
  const chunks = [];
  let totalBytes = 0;
  let truncated = false;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;
      const chunk = value instanceof Uint8Array ? value : new Uint8Array(value);
      if (totalBytes + chunk.byteLength > maxBytes) {
        if (!allowTruncate) {
          throw new Error(`MCP server '${serverId}' ${label} exceeded ${maxBytes}-byte limit`);
        }
        const remain = maxBytes - totalBytes;
        if (remain > 0) {
          chunks.push(chunk.subarray(0, remain));
          totalBytes += remain;
        }
        truncated = true;
        break;
      }
      chunks.push(chunk);
      totalBytes += chunk.byteLength;
    }
  } finally {
    await reader.cancel().catch(() => {});
  }

  if (chunks.length === 0) {
    return { text: "", truncated, bytesRead: totalBytes };
  }
  const merged = new Uint8Array(totalBytes);
  let off = 0;
  for (const c of chunks) {
    merged.set(c, off);
    off += c.byteLength;
  }
  const dec = new TextDecoder("utf-8", { fatal: false });
  return {
    text: truncated ? dec.decode(merged, { stream: true }) : dec.decode(merged),
    truncated,
    bytesRead: totalBytes,
  };
}

function consumeSseChunk(state, value, { maxEventBytes, maxTotalBytes = Infinity, onEvent, serverId, label }) {
  const chunk = value instanceof Uint8Array ? value : new Uint8Array(value);
  state.totalBytes += chunk.byteLength;
  if (state.totalBytes > maxTotalBytes) {
    throw new Error(`MCP server '${serverId}' ${label} SSE stream exceeded ${maxTotalBytes}-byte limit`);
  }
  state.buf += state.dec.decode(chunk, { stream: true });
  state.buf = parseSseBuffer(state.buf, onEvent);
  const unfinishedBytes = Buffer.byteLength(state.buf, "utf-8");
  if (unfinishedBytes > maxEventBytes) {
    throw new Error(
      `MCP server '${serverId}' ${label} unterminated SSE event exceeded ${maxEventBytes}-byte limit (${unfinishedBytes} bytes)`
    );
  }
}

function extractJsonRpcResult(msg, method, serverId) {
  if (!msg || typeof msg !== "object" || Array.isArray(msg)) {
    throw new Error(`MCP server '${serverId}' returned malformed JSON-RPC envelope for '${method}'`);
  }
  if (msg.error) {
    throw new Error(redactSensitiveText(msg.error.message || JSON.stringify(msg.error)));
  }
  if (!Object.prototype.hasOwnProperty.call(msg, "result")) {
    throw new Error(
      `MCP server '${serverId}' returned malformed JSON-RPC response for '${method}': missing 'result' and 'error'`
    );
  }
  return msg.result;
}

const MAX_HTTP_REDIRECTS = 3;
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

function isBlockedMetadataOrLinkLocalHost(rawHostname) {
  let host = String(rawHostname || "").trim().toLowerCase();
  if (host.startsWith("[") && host.endsWith("]")) {
    host = host.slice(1, -1);
  }
  const zoneIdx = host.indexOf("%");
  if (zoneIdx >= 0) host = host.slice(0, zoneIdx);
  host = host.replace(/\.+$/, "");
  if (!host) return true;

  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (v4) {
    const a = Number(v4[1]);
    const b = Number(v4[2]);
    return (a === 169 && b === 254) || a === 0;
  }

  if (host.includes(":")) {
    if (host === "::") return true;
    const mappedV4 = /^::ffff:(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
    if (mappedV4) {
      const a = Number(mappedV4[1]);
      const b = Number(mappedV4[2]);
      return (a === 169 && b === 254) || a === 0;
    }
    const mappedHex = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(host);
    if (mappedHex) {
      const hi = parseInt(mappedHex[1], 16);
      const a = (hi >> 8) & 0xff;
      const b = hi & 0xff;
      return (a === 169 && b === 254) || a === 0;
    }
    const firstPart = host.split(":")[0];
    if (firstPart) {
      const h0 = parseInt(firstPart, 16);
      if (Number.isFinite(h0) && (h0 & 0xffc0) === 0xfe80) {
        return true;
      }
    }
  }
  return false;
}

function stripBodyHeaders(headers) {
  if (!headers || typeof headers !== "object") return headers;
  const out = {};
  for (const [k, v] of Object.entries(headers)) {
    const low = k.toLowerCase();
    if (low === "content-type" || low === "content-length") continue;
    out[k] = v;
  }
  return out;
}

async function fetchSameOrigin(initialUrl, init = {}, { maxRedirects = MAX_HTTP_REDIRECTS, expectedOrigin = "" } = {}) {
  let currentUrl = validateHttpUrl(initialUrl);
  const origin = expectedOrigin || new URL(currentUrl).origin;
  if (new URL(currentUrl).origin !== origin) {
    throw new Error(`Refused cross-origin request (expected ${origin}, got ${new URL(currentUrl).origin})`);
  }
  let currentMethod = String(init.method || "GET").toUpperCase();
  let currentBody = init.body;
  let currentHeaders = init.headers ? { ...init.headers } : undefined;

  for (let hop = 0; hop <= maxRedirects; hop++) {
    const res = await fetch(currentUrl, {
      ...init,
      method: currentMethod,
      body: currentBody,
      headers: currentHeaders,
      redirect: "manual",
    });
    if (!REDIRECT_STATUSES.has(res.status)) {
      return res;
    }
    const location = res.headers.get("location");
    if (!location) {
      return res;
    }
    await res.body?.cancel().catch(() => {});
    if (hop >= maxRedirects) {
      throw new Error(`Too many redirects (exceeded ${maxRedirects})`);
    }
    const nextUrl = validateHttpUrl(new URL(location, currentUrl).href);
    const nextOrigin = new URL(nextUrl).origin;
    if (nextOrigin !== origin) {
      throw new Error(`Refused cross-origin redirect from ${origin} to ${nextOrigin}`);
    }
    if (res.status === 303 || ((res.status === 301 || res.status === 302) && currentMethod === "POST")) {
      currentMethod = "GET";
      currentBody = undefined;
      currentHeaders = stripBodyHeaders(currentHeaders);
    }
    currentUrl = nextUrl;
  }
  throw new Error(`Too many redirects (exceeded ${maxRedirects})`);
}

export function validateHttpUrl(rawUrl) {
  const s = String(rawUrl || "").trim();
  if (!s) {
    throw new Error("URL is required for HTTP/SSE transport");
  }
  let u;
  try {
    u = new URL(s);
  } catch {
    throw new Error(`Invalid URL '${s}'`);
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") {
    throw new Error(`Unsupported URL protocol '${u.protocol}'; only http: and https: are allowed`);
  }
  if (isBlockedMetadataOrLinkLocalHost(u.hostname)) {
    throw new Error(`Blocked link-local/metadata/unspecified URL host '${u.hostname}'`);
  }
  return u.href;
}

function parseSseBuffer(buffer, onEvent) {
  let rest = String(buffer || "");
  while (true) {
    const match = /\r?\n\r?\n/.exec(rest);
    if (!match) break;
    const block = rest.slice(0, match.index);
    rest = rest.slice(match.index + match[0].length);
    if (!block.trim()) continue;
    let eventType = "message";
    const dataLines = [];
    for (const line of block.split(/\r?\n/)) {
      if (!line || line.startsWith(":")) continue;
      const idx = line.indexOf(":");
      const field = idx >= 0 ? line.slice(0, idx) : line;
      let val = idx >= 0 ? line.slice(idx + 1) : "";
      if (val.startsWith(" ")) val = val.slice(1);
      if (field === "event") eventType = val;
      else if (field === "data") dataLines.push(val);
    }
    if (dataLines.length > 0) {
      onEvent({ event: eventType, data: dataLines.join("\n") });
    }
  }
  return rest;
}

export class HttpMcpServer {
  constructor(id, cfg, opts = {}) {
    this.id = id;
    this.cfg = cfg;
    this.vars = opts.vars || {};
    this.transport = cfg.transport === "sse" ? "sse" : "http";
    this.nextId = 1;
    this.stopped = false;
    this.readyPromise = null;
    this.tools = [];
    this.sessionId = "";
    this.activeRequests = new Set();
    this.sseAbort = null;
    this.sseEndpoint = "";
    this.pending = new Map();
    this.maxResponseBytes = resolvePositiveByteLimit(opts.maxResponseBytes ?? cfg.maxResponseBytes, MAX_HTTP_RESPONSE_BYTES);
    this.maxErrorBytes = resolvePositiveByteLimit(opts.maxErrorBytes ?? cfg.maxErrorBytes, MAX_HTTP_ERROR_BYTES);
    this.maxSseEventBytes = resolvePositiveByteLimit(opts.maxSseEventBytes ?? cfg.maxSseEventBytes, MAX_SSE_EVENT_BYTES);
  }

  _resolvedUrl() {
    const raw = expandTemplateStr(this.cfg.url || "", this.vars);
    return validateHttpUrl(raw);
  }

  _buildHeaders(extra = {}) {
    const out = {};
    const seen = new Map();
    const put = (k, v) => {
      const low = String(k).toLowerCase();
      if (seen.has(low)) {
        delete out[seen.get(low)];
      }
      seen.set(low, k);
      out[k] = v;
    };
    if (this.cfg.headers && typeof this.cfg.headers === "object" && !Array.isArray(this.cfg.headers)) {
      for (const [k, v] of Object.entries(this.cfg.headers)) {
        if (v !== undefined && v !== null) put(k, expandTemplateStr(v, this.vars));
      }
    }
    for (const [k, v] of Object.entries(extra)) {
      if (v !== undefined && v !== null) put(k, String(v));
    }
    return out;
  }

  ensureStarted() {
    if (this.stopped) {
      return Promise.reject(new Error(`MCP server '${this.id}' is stopped`));
    }
    if (this.readyPromise) return this.readyPromise;
    this.readyPromise = this._startInternal().catch((err) => {
      this.readyPromise = null;
      throw err;
    });
    return this.readyPromise;
  }

  async _startInternal() {
    const startTimeoutMs = Math.max(5000, Number(this.cfg.startTimeoutSec || 30) * 1000);
    const deadlineAt = Date.now() + startTimeoutMs;
    const remMs = (label, capMs = Infinity) =>
      Math.min(capMs, remainingMsFromDeadline(deadlineAt, this.id, label));

    if (this.transport === "sse") {
      const url = this._resolvedUrl();
      await this._connectSse(url, remMs("SSE connect"));
      await this._sseRequest(
        "initialize",
        {
          protocolVersion: "2025-03-26",
          capabilities: {},
          clientInfo: { name: "gemini-mcp-hub", version: "1.0.0" },
        },
        remMs("initialize")
      );
      await this._sseRequest("notifications/initialized", {}, remMs("notifications/initialized", 5000)).catch(() => {});
    } else {
      await this._httpRequest(
        "initialize",
        {
          protocolVersion: "2025-03-26",
          capabilities: {},
          clientInfo: { name: "gemini-mcp-hub", version: "1.0.0" },
        },
        remMs("initialize")
      );
      await this._httpRequest("notifications/initialized", {}, remMs("notifications/initialized", 5000)).catch(() => {});
    }

    const tools = [];
    let cursor = undefined;
    for (let page = 0; page < MAX_TOOLS_PAGES; page++) {
      const pageTimeoutMs = remMs(`tools/list page ${page + 1}`);
      const listRes =
        this.transport === "sse"
          ? await this._sseRequest("tools/list", cursor ? { cursor } : {}, pageTimeoutMs)
          : await this._httpRequest("tools/list", cursor ? { cursor } : {}, pageTimeoutMs);
      if (!listRes || typeof listRes !== "object" || !Array.isArray(listRes.tools)) {
        throw new Error(`MCP server '${this.id}' returned invalid tools/list result shape`);
      }
      tools.push(...listRes.tools);
      if (!listRes.nextCursor) break;
      cursor = listRes.nextCursor;
    }
    this.tools = tools;
    return tools;
  }

  async _httpRequest(method, params = {}, timeoutMs = DEFAULT_START_TIMEOUT_MS, signal = null) {
    if (this.stopped) {
      throw new Error(`MCP server '${this.id}' is stopped`);
    }
    if (signal?.aborted) {
      throw new Error(`MCP server '${this.id}' request '${method}' aborted`);
    }

    const url = this._resolvedUrl();
    const isNotif = method.startsWith("notifications/");
    const id = isNotif ? undefined : this.nextId++;
    const payload = id !== undefined ? { jsonrpc: "2.0", id, method, params } : { jsonrpc: "2.0", method, params };
    const headers = this._buildHeaders({
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
      ...(this.sessionId ? { "Mcp-Session-Id": this.sessionId } : {}),
    });

    const ac = new AbortController();
    this.activeRequests.add(ac);
    let timedOut = false;
    let abortedExternally = false;
    const timer = setTimeout(() => {
      timedOut = true;
      ac.abort();
    }, timeoutMs);
    const onAbort = () => {
      abortedExternally = true;
      ac.abort();
    };
    if (signal) signal.addEventListener("abort", onAbort, { once: true });

    try {
      const res = await fetchSameOrigin(url, {
        method: "POST",
        headers,
        body: JSON.stringify(payload),
        signal: ac.signal,
      }, { expectedOrigin: new URL(url).origin });
      const sid = res.headers.get("mcp-session-id");
      if (sid) this.sessionId = sid;

      if (!res.ok) {
        const errRes = await readBoundedText(res, this.maxErrorBytes, {
          serverId: this.id,
          label: `error response (${method})`,
          allowTruncate: true,
        }).catch(() => ({ text: "", truncated: false }));
        if (res.status === 404 && this.sessionId && !isNotif) {
          this.sessionId = "";
          this.readyPromise = null;
        }
        const truncNote = errRes.truncated ? ` ... [error body truncated: exceeded ${this.maxErrorBytes}-byte limit]` : "";
        throw new Error(redactSensitiveText(`HTTP ${res.status} (${method}): ${errRes.text.slice(0, 300)}${truncNote}`));
      }

      if (isNotif) {
        await res.body?.cancel().catch(() => {});
        return {};
      }
      if (res.status === 202 || res.status === 204) {
        await res.body?.cancel().catch(() => {});
        throw new Error(
          `MCP server '${this.id}' returned HTTP ${res.status} without JSON-RPC result for '${method}'`
        );
      }

      const ctype = (res.headers.get("content-type") || "").toLowerCase();
      if (ctype.includes("text/event-stream")) {
        if (!res.body) {
          throw new Error(`MCP server '${this.id}' returned empty SSE stream`);
        }
        const reader = res.body.getReader();
        const sseState = { dec: new TextDecoder("utf-8"), buf: "", totalBytes: 0 };
        let matched = null;

        const handleSsePayload = ({ data }) => {
          if (matched) return;
          let msg;
          try {
            msg = JSON.parse(data);
          } catch {
            return;
          }
          const list = Array.isArray(msg) ? msg : [msg];
          for (const item of list) {
            if (item && typeof item === "object" && item.id === id) {
              matched = item;
              return;
            }
          }
        };

        try {
          while (!matched) {
            const { value, done } = await reader.read();
            if (done) break;
            if (!value || value.byteLength === 0) continue;
            consumeSseChunk(sseState, value, {
              maxEventBytes: this.maxSseEventBytes,
              maxTotalBytes: this.maxResponseBytes,
              onEvent: handleSsePayload,
              serverId: this.id,
              label: method,
            });
          }
          if (!matched) {
            sseState.buf += sseState.dec.decode();
            if (sseState.buf.trim()) {
              parseSseBuffer(`${sseState.buf}\n\n`, handleSsePayload);
            }
          }
        } finally {
          await reader.cancel().catch(() => {});
        }

        if (!matched) {
          throw new Error(`MCP server '${this.id}' closed stream before response for '${method}'`);
        }
        return extractJsonRpcResult(matched, method, this.id);
      }

      const { text: rawText } = await readBoundedText(res, this.maxResponseBytes, {
        serverId: this.id,
        label: `response (${method})`,
        allowTruncate: false,
      });
      if (!rawText.trim()) {
        throw new Error(`MCP server '${this.id}' returned empty response body for '${method}'`);
      }
      const parsed = JSON.parse(rawText);
      const list = Array.isArray(parsed) ? parsed : [parsed];
      const msg = list.find((item) => item && typeof item === "object" && item.id === id);
      if (!msg) {
        throw new Error(
          `MCP server '${this.id}' returned JSON-RPC response without matching id (${id}) for '${method}'`
        );
      }
      return extractJsonRpcResult(msg, method, this.id);
    } catch (err) {
      if (timedOut) {
        throw new Error(`MCP server '${this.id}' request '${method}' timed out after ${Math.round(timeoutMs / 1000)}s`);
      }
      if (abortedExternally || this.stopped) {
        throw new Error(`MCP server '${this.id}' request '${method}' aborted`);
      }
      throw new Error(redactSensitiveText(err?.message || String(err)));
    } finally {
      clearTimeout(timer);
      if (signal) signal.removeEventListener("abort", onAbort);
      this.activeRequests.delete(ac);
    }
  }

  _rejectAllSsePending(reason) {
    for (const [id, entry] of this.pending.entries()) {
      clearTimeout(entry.timer);
      entry.cleanup?.();
      entry.reject(new Error(reason));
      this.pending.delete(id);
    }
  }

  async _connectSse(baseUrl, startTimeoutMs) {
    const ac = new AbortController();
    this.sseAbort = ac;
    this.sseEndpoint = "";

    let startTimedOut = false;
    const startupTimer = setTimeout(() => {
      startTimedOut = true;
      ac.abort();
    }, startTimeoutMs);

    let res;
    try {
      res = await fetchSameOrigin(baseUrl, {
        method: "GET",
        headers: this._buildHeaders({ Accept: "text/event-stream" }),
        signal: ac.signal,
      }, { expectedOrigin: new URL(baseUrl).origin });
    } catch (err) {
      clearTimeout(startupTimer);
      this.sseAbort = null;
      throw new Error(
        startTimedOut
          ? `MCP server '${this.id}' SSE connect timed out after ${Math.round(startTimeoutMs / 1000)}s`
          : redactSensitiveText(err?.message || String(err))
      );
    }

    if (!res.ok || !res.body) {
      clearTimeout(startupTimer);
      const errRes = await readBoundedText(res, this.maxErrorBytes, {
        serverId: this.id,
        label: "SSE connect error response",
        allowTruncate: true,
      }).catch(() => ({ text: "", truncated: false }));
      this.sseAbort = null;
      const truncNote = errRes.truncated ? ` ... [error body truncated: exceeded ${this.maxErrorBytes}-byte limit]` : "";
      throw new Error(redactSensitiveText(`SSE HTTP ${res.status}: ${errRes.text.slice(0, 300)}${truncNote}`));
    }

    const reader = res.body.getReader();

    await new Promise((resolveEndpoint, rejectEndpoint) => {
      let endpointSettled = false;
      const failEndpoint = (err) => {
        if (!endpointSettled) {
          endpointSettled = true;
          clearTimeout(startupTimer);
          rejectEndpoint(err);
        }
      };
      const passEndpoint = (ep) => {
        if (!endpointSettled) {
          endpointSettled = true;
          clearTimeout(startupTimer);
          this.sseEndpoint = ep;
          resolveEndpoint();
        }
      };

      const onSseEvent = ({ event, data }) => {
        const trimmed = String(data || "").trim();
        if (!trimmed) return;
        if (!this.sseEndpoint && (event === "endpoint" || (!trimmed.startsWith("{") && !trimmed.startsWith("[")))) {
          try {
            const resolved = validateHttpUrl(new URL(trimmed, baseUrl).href);
            const expectedOrigin = new URL(baseUrl).origin;
            const actualOrigin = new URL(resolved).origin;
            if (actualOrigin !== expectedOrigin) {
              throw new Error(
                `MCP server '${this.id}' SSE endpoint origin mismatch (expected ${expectedOrigin}, got ${actualOrigin})`
              );
            }
            passEndpoint(resolved);
          } catch (err) {
            failEndpoint(err);
          }
          return;
        }
        let parsed;
        try {
          parsed = JSON.parse(trimmed);
        } catch {
          return;
        }
        const list = Array.isArray(parsed) ? parsed : [parsed];
        for (const msg of list) {
          if (msg && typeof msg === "object" && msg.id !== undefined) {
            const entry = this.pending.get(msg.id);
            if (!entry) continue;
            clearTimeout(entry.timer);
            entry.cleanup?.();
            this.pending.delete(msg.id);
            if (msg.error) {
              entry.reject(new Error(redactSensitiveText(msg.error.message || JSON.stringify(msg.error))));
            } else if (!Object.prototype.hasOwnProperty.call(msg, "result")) {
              entry.reject(
                new Error(`MCP server '${this.id}' returned malformed SSE JSON-RPC response (missing 'result' and 'error')`)
              );
            } else {
              entry.resolve(msg.result);
            }
          }
        }
      };

      (async () => {
        const sseState = { dec: new TextDecoder("utf-8"), buf: "", totalBytes: 0 };
        let streamFailReason = "";
        try {
          while (true) {
            const { value, done } = await reader.read();
            if (done) break;
            if (!value || value.byteLength === 0) continue;
            consumeSseChunk(sseState, value, {
              maxEventBytes: this.maxSseEventBytes,
              maxTotalBytes: Infinity,
              onEvent: onSseEvent,
              serverId: this.id,
              label: "SSE stream",
            });
          }
          sseState.buf += sseState.dec.decode();
          if (sseState.buf.trim()) {
            parseSseBuffer(`${sseState.buf}\n\n`, onSseEvent);
          }
          failEndpoint(
            new Error(
              startTimedOut
                ? `MCP server '${this.id}' SSE endpoint timed out after ${Math.round(startTimeoutMs / 1000)}s`
                : `MCP server '${this.id}' SSE stream closed before endpoint event`
            )
          );
        } catch (err) {
          streamFailReason = startTimedOut
            ? `MCP server '${this.id}' SSE endpoint timed out after ${Math.round(startTimeoutMs / 1000)}s`
            : redactSensitiveText(err?.message || String(err));
          failEndpoint(new Error(streamFailReason));
        } finally {
          clearTimeout(startupTimer);
          await reader.cancel().catch(() => {});
          if (this.sseAbort === ac) {
            this.sseAbort = null;
            this.sseEndpoint = "";
            this.readyPromise = null;
          }
          this._rejectAllSsePending(streamFailReason || `MCP server '${this.id}' SSE stream disconnected`);
        }
      })();
    });
  }

  async _sseRequest(method, params = {}, timeoutMs = DEFAULT_START_TIMEOUT_MS, signal = null) {
    if (this.stopped) {
      throw new Error(`MCP server '${this.id}' is stopped`);
    }
    if (signal?.aborted) {
      throw new Error(`MCP server '${this.id}' request '${method}' aborted`);
    }
    if (!this.sseEndpoint) {
      throw new Error(`MCP server '${this.id}' SSE endpoint is not ready`);
    }

    const endpoint = this.sseEndpoint;
    const expectedOrigin = new URL(this._resolvedUrl()).origin;
    const isNotif = method.startsWith("notifications/");
    const headers = this._buildHeaders({ "Content-Type": "application/json" });

    if (isNotif) {
      await fetchSameOrigin(endpoint, {
        method: "POST",
        headers,
        body: JSON.stringify({ jsonrpc: "2.0", method, params }),
        signal: AbortSignal.timeout(Math.min(timeoutMs, 5000)),
      }, { expectedOrigin }).catch(() => {});
      return {};
    }

    const id = this.nextId++;
    return await new Promise((resolve, reject) => {
      const postAc = new AbortController();
      let settled = false;
      let onAbort = null;

      const finish = (err, val) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (onAbort && signal) signal.removeEventListener("abort", onAbort);
        this.pending.delete(id);
        postAc.abort();
        if (err) reject(err);
        else resolve(val);
      };

      const timer = setTimeout(() => {
        finish(new Error(`MCP server '${this.id}' request '${method}' timed out after ${Math.round(timeoutMs / 1000)}s`));
      }, timeoutMs);

      if (signal) {
        onAbort = () => {
          finish(new Error(`MCP server '${this.id}' request '${method}' aborted`));
        };
        signal.addEventListener("abort", onAbort, { once: true });
      }

      this.pending.set(id, {
        resolve: (val) => finish(null, val),
        reject: (err) => finish(err),
        timer,
        cleanup: () => {
          if (onAbort && signal) signal.removeEventListener("abort", onAbort);
          postAc.abort();
        },
      });

      fetchSameOrigin(endpoint, {
        method: "POST",
        headers,
        body: JSON.stringify({ jsonrpc: "2.0", id, method, params }),
        signal: postAc.signal,
      }, { expectedOrigin })
        .then(async (res) => {
          if (settled) return;
          if (!res.ok) {
            const errRes = await readBoundedText(res, this.maxErrorBytes, {
              serverId: this.id,
              label: `SSE error response (${method})`,
              allowTruncate: true,
            }).catch(() => ({ text: "", truncated: false }));
            const truncNote = errRes.truncated ? ` ... [error body truncated: exceeded ${this.maxErrorBytes}-byte limit]` : "";
            finish(new Error(redactSensitiveText(`HTTP ${res.status} (${method}): ${errRes.text.slice(0, 300)}${truncNote}`)));
            return;
          }
          const ctype = (res.headers.get("content-type") || "").toLowerCase();
          if (res.status === 200 && ctype.includes("application/json")) {
            let txt = "";
            try {
              const bounded = await readBoundedText(res, this.maxResponseBytes, {
                serverId: this.id,
                label: `SSE POST response (${method})`,
                allowTruncate: false,
              });
              txt = bounded.text;
            } catch (readErr) {
              finish(readErr);
              return;
            }
            if (txt.trim()) {
              let parsed;
              try {
                parsed = JSON.parse(txt);
              } catch (parseErr) {
                finish(new Error(redactSensitiveText(parseErr?.message || "Invalid JSON response")));
                return;
              }
              const list = Array.isArray(parsed) ? parsed : [parsed];
              const hit = list.find((m) => m && typeof m === "object" && m.id === id);
              if (hit) {
                try {
                  const val = extractJsonRpcResult(hit, method, this.id);
                  finish(null, val);
                } catch (rpcErr) {
                  finish(rpcErr);
                }
                return;
              }
            }
          } else {
            await res.body?.cancel().catch(() => {});
          }
        })
        .catch((err) => {
          if (!settled) {
            finish(new Error(redactSensitiveText(err?.message || String(err))));
          }
        });
    });
  }

  async request(method, params = {}, timeoutMs = 90000, signal = null) {
    if (this.stopped) {
      throw new Error(`MCP server '${this.id}' is stopped`);
    }
    if (signal?.aborted) {
      throw new Error(`MCP server '${this.id}' request '${method}' aborted`);
    }
    const deadlineAt = Date.now() + Math.max(1, Number(timeoutMs) || 90000);
    await new Promise((resolve, reject) => {
      let settled = false;
      const cleanup = () => {
        clearTimeout(timer);
        if (signal) signal.removeEventListener("abort", onAbort);
      };
      const done = (err) => {
        if (settled) return;
        settled = true;
        cleanup();
        if (err) reject(err);
        else resolve();
      };
      const timer = setTimeout(() => {
        done(new Error(`MCP server '${this.id}' request '${method}' timed out after ${Math.round(timeoutMs / 1000)}s`));
      }, Math.max(1, deadlineAt - Date.now()));
      const onAbort = () => {
        done(new Error(`MCP server '${this.id}' request '${method}' aborted`));
      };
      if (signal) signal.addEventListener("abort", onAbort, { once: true });
      this.ensureStarted().then(() => done(null), (err) => done(err));
    });
    const remainingMs = remainingMsFromDeadline(deadlineAt, this.id, `request '${method}'`);
    return this.transport === "sse"
      ? await this._sseRequest(method, params, remainingMs, signal)
      : await this._httpRequest(method, params, remainingMs, signal);
  }

  async stop() {
    this.stopped = true;
    this.readyPromise = null;
    this.sseEndpoint = "";
    for (const ac of this.activeRequests) {
      try {
        ac.abort();
      } catch {}
    }
    this.activeRequests.clear();
    this._rejectAllSsePending(`MCP server '${this.id}' stopped`);
    if (this.sseAbort) {
      try {
        this.sseAbort.abort();
      } catch {}
      this.sseAbort = null;
    }
    const sid = this.sessionId;
    this.sessionId = "";
    if (sid && this.transport === "http") {
      try {
        const url = this._resolvedUrl();
        await fetchSameOrigin(url, {
          method: "DELETE",
          headers: this._buildHeaders({ "Mcp-Session-Id": sid }),
          signal: AbortSignal.timeout(1500),
        }, { expectedOrigin: new URL(url).origin }).catch(() => {});
      } catch {}
    }
  }

  async stopForRestart() {
    await this.stop();
    this.stopped = false;
  }
}
