// In-memory Cloudflare Durable Object + SQLite test host for running worker/relay-do.mjs directly in Node.

import { DatabaseSync } from "node:sqlite";
import { register } from "node:module";

let loaderRegistered = false;
function ensureCloudflareLoader() {
  if (loaderRegistered) return;
  loaderRegistered = true;
  const loaderSource = `
export function resolve(specifier, context, nextResolve) {
  if (specifier === "cloudflare:workers") {
    return { url: "cloudflare:workers-mock", shortCircuit: true };
  }
  return nextResolve(specifier, context);
}
export function load(url, context, nextLoad) {
  if (url === "cloudflare:workers-mock") {
    return {
      format: "module",
      shortCircuit: true,
      source: "export class DurableObject { constructor(ctx, env) { this.ctx = ctx; this.env = env; } }",
    };
  }
  return nextLoad(url, context);
}
`;
  const dataUrl = `data:text/javascript;base64,${Buffer.from(loaderSource, "utf8").toString("base64")}`;
  register(dataUrl);
}

export class MockDoWebSocket {
  constructor(tag = "client", onSend = null) {
    this.tag = tag;
    this.readyState = 1;
    this.sent = [];
    this._attachment = {};
    this._onSend = onSend;
  }
  serializeAttachment(obj) {
    this._attachment = obj ? structuredClone(obj) : {};
  }
  deserializeAttachment() {
    return structuredClone(this._attachment);
  }
  send(payload) {
    const str = typeof payload === "string" ? payload : Buffer.from(payload).toString("utf8");
    this.sent.push(str);
    if (typeof this._onSend === "function") {
      try {
        this._onSend(JSON.parse(str), str, this);
      } catch {
        this._onSend(null, str, this);
      }
    }
  }
  close() {
    this.readyState = 3;
  }
}

function createSqlStorage(db) {
  return {
    exec(query, ...params) {
      const q = String(query || "").trim();
      if (/^(?:SELECT|PRAGMA|WITH|EXPLAIN)\b/i.test(q)) {
        const rows = db.prepare(q).all(...params);
        return {
          toArray: () => rows,
          rowsWritten: 0,
        };
      }
      if (params.length === 0) {
        db.exec(q);
        const changed = db.prepare("SELECT changes() AS c").get();
        return {
          toArray: () => [],
          rowsWritten: Number(changed?.c || 0),
        };
      }
      const info = db.prepare(q).run(...params);
      return {
        toArray: () => [],
        rowsWritten: Number(info?.changes || 0),
      };
    },
  };
}

export async function createTestRelayHub({
  deviceId = "dev_test",
  mode = "auto",
  sessionSecret = "test-do-session-secret-0123456789abcdef",
} = {}) {
  ensureCloudflareLoader();
  const { RelayHub } = await import("../../worker/relay-do.mjs");
  const db = new DatabaseSync(":memory:");
  const sql = createSqlStorage(db);
  const socketsByTag = new Map([
    ["client", []],
    ["ui", []],
  ]);
  let scheduledAlarm = null;
  let currentEnv = sessionSecret ? { SESSION_SECRET: sessionSecret } : {};

  const ctx = {
    storage: {
      sql,
      async setAlarm(ts) {
        scheduledAlarm = Number(ts);
      },
      async deleteAll() {
        db.close();
      },
    },
    getWebSockets(tag) {
      return [...(socketsByTag.get(tag) || [])];
    },
    waitUntil(p) {
      Promise.resolve(p).catch(() => {});
    },
    blockConcurrencyWhile(fn) {
      return Promise.resolve().then(fn);
    },
  };

  const clearTimers = (inst) => {
    for (const entry of inst.pendingRpc.values()) {
      if (entry.timer) clearTimeout(entry.timer);
      if (entry.escalateTimer) clearTimeout(entry.escalateTimer);
    }
    inst.pendingRpc.clear();
    inst._ephemeralApprovals?._clearExpiryTimer?.();
    if (inst._tg?.expiryTimer) {
      clearTimeout(inst._tg.expiryTimer);
      inst._tg.expiryTimer = null;
    }
  };

  const initialHub = new RelayHub(ctx, currentEnv);
  initialHub._ensureSchema();
  await initialHub.syncAuthMeta({ deviceId, tokenEpoch: 1000 });
  if (mode) {
    initialHub._setKv("mode", mode);
  }

  let nextConnSeq = 1;
  return {
    hub: initialHub,
    db,
    socketsByTag,
    getScheduledAlarm: () => scheduledAlarm,
    attachClient(opts = {}) {
      const ws = new MockDoWebSocket("client", opts.onSend);
      const connId = opts.connId || `conn_test_${nextConnSeq++}`;
      ws.serializeAttachment({
        role: "client",
        connId,
        ready: opts.ready !== false,
        caps: opts.caps || ["cancel"],
        connectedAt: opts.connectedAt ?? Date.now(),
        host: opts.host || "test-host",
        os: opts.os || "win32",
      });
      socketsByTag.get("client").push(ws);
      return ws;
    },
    async detachClient(ws) {
      const list = socketsByTag.get("client");
      if (list) {
        const idx = list.indexOf(ws);
        if (idx >= 0) list.splice(idx, 1);
      }
      if (typeof ws?.close === "function") ws.close();
      await this.hub.webSocketClose(ws);
    },
    reload(opts = {}) {
      clearTimers(this.hub);
      if (Object.hasOwn(opts, "sessionSecret")) {
        currentEnv = opts.sessionSecret ? { SESSION_SECRET: opts.sessionSecret } : {};
      }
      const fresh = new RelayHub(ctx, currentEnv);
      this.hub = fresh;
      return fresh;
    },
    attachUi(opts = {}) {
      const ws = new MockDoWebSocket("ui", opts.onSend);
      socketsByTag.get("ui").push(ws);
      return ws;
    },
    cleanup() {
      clearTimers(this.hub);
      try {
        db.close();
      } catch {}
    },
  };
}
