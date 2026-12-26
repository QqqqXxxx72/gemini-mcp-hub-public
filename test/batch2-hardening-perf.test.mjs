// Targeted regression suite for Batch 2:
// - SEC-M1: Private/link-local/metadata/unspecified IP policy & DNS guard + browser_evaluate comment fix
// - SEC-M2: OAuth DCR bound-client eviction protection & refresh_token hardening/rotation
// - SEC-M3: HSTS on https:, Cache-Control: no-store defaults, OAuth 302 security headers, static _headers
// - LOW-01 ~ LOW-05: authorize same-origin, strict htmlRes CSP, favicon CSP, Referer fallback,
//   change-password rate limit, stdio stderr/log redaction + 0o600 mode, OCR safe env, URL cred redaction
// - PERF-P0a/P0b/P1: console CSS/HTML/no-reflow/patch-fast-path/bulk-toggle-pool/grant-tick,
//   runGrepSearch early-stop proof, fs-index true LRU & O(1) file delete proof, file-tx sha256 reuse & BOM UTF-8
// - Dead code removal & DOC-D1 console UI policy drift alignment
// Runs directly via: node test/batch2-hardening-perf.test.mjs (offline, temp dirs only).

import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import vm from "node:vm";
import { InProcessBrowserServer } from "../client/browser-engine.mjs";
import { assertExpectedSha256 } from "../client/file-tx.mjs";
import { WorkspaceFsIndexManager } from "../client/fs-index.mjs";
import { setupLogFile } from "../client/index.mjs";
import { StdioMcpServer } from "../client/stdio-mcp.mjs";
import { executeTool, stopToolsSubsystem } from "../client/tools.mjs";
import * as publicDomain from "../public/domain-policy.js";
import * as sharedDomain from "../shared/domain-policy.mjs";
import { redactSensitiveText } from "../shared/sensitive.mjs";
import { createSessionCookie } from "../worker/crypto.mjs";
import { checkSameOrigin, jsonRes } from "../worker/http-util.mjs";
import { FakeConsoleWs, createConsoleHarness, makeJsonRes } from "./helpers/mock-dom.mjs";
import { createTestRelayHub } from "./helpers/mock-relay-do.mjs";

const ROOT = path.resolve(import.meta.dirname, "..");

async function withTempDir(prefix, fn) {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), prefix));
  try {
    return await fn(dir);
  } finally {
    stopToolsSubsystem();
    await fs.rm(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 }).catch(() => {});
  }
}

function createSqliteWrapper(db) {
  return {
    exec(query, ...params) {
      const q = String(query || "").trim();
      if (/^(?:SELECT|PRAGMA|WITH|EXPLAIN)\b/i.test(q)) {
        const rows = db.prepare(q).all(...params);
        return { toArray: () => rows, rowsWritten: 0 };
      }
      if (params.length === 0) {
        db.exec(q);
        const changed = db.prepare("SELECT changes() AS c").get();
        return { toArray: () => [], rowsWritten: Number(changed?.c || 0) };
      }
      const info = db.prepare(q).run(...params);
      return { toArray: () => [], rowsWritten: Number(info?.changes || 0) };
    },
  };
}

async function createTestRegistryHub(envOverrides = {}) {
  // Ensure cloudflare:workers loader is registered via mock-relay-do helper
  const dummy = await createTestRelayHub({ deviceId: "dev_dummy_reg" });
  dummy.cleanup();

  const { RegistryHub } = await import("../worker/registry-do.mjs");
  const db = new DatabaseSync(":memory:");
  const sql = createSqliteWrapper(db);
  const env = {
    ADMIN_PASSWORD: "AdminPassword!234",
    CLIENT_TOKEN: "client-token-secret-xyz",
    SESSION_SECRET: "session-secret-0123456789abcdef0123456789",
    ...envOverrides,
  };
  const ctx = { storage: { sql } };
  const hub = new RegistryHub(ctx, env);
  return {
    hub,
    db,
    env,
    async postJson(p, body) {
      const r = await hub.fetch(
        new Request(`https://do${p}`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body),
        })
      );
      return { status: r.status, data: await r.json() };
    },
    cleanup() {
      try {
        db.close();
      } catch {}
    },
  };
}

async function flushMicrotasks(turns = 5) {
  for (let i = 0; i < turns; i++) {
    await new Promise((r) => setTimeout(r, 0));
  }
}

async function waitFor(predicate, timeoutMs = 3000, stepMs = 15) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await predicate()) return;
    await new Promise((r) => setTimeout(r, stepMs));
  }
  throw new Error(`Timed out after ${timeoutMs}ms`);
}

// =========================================================================
// 1. SEC-M1: Private/link-local IP policy, DNS guard & evaluate comment polish
// =========================================================================
async function testSecM1DomainPolicyAndDnsGuard() {
  const emptyPolicy = { blockedDomains: [], allowedDomains: [], strictAllowlist: false };
  const privateBlockedUrls = [
    "http://169.254.169.254/latest/meta-data",
    "http://169.254.170.2/v2/credentials",
    "http://10.0.0.1/",
    "http://172.16.0.1/",
    "http://172.31.255.254/",
    "http://192.168.1.1/",
    "http://100.64.0.1/",
    "http://100.127.255.254/",
    "http://0.0.0.0/",
    "http://0.1.2.3/",
    "http://[fc00::1]/",
    "http://[fd12:3456::1]/",
    "http://[fe80::1]/",
    "http://[febf::1]/",
    "http://[::]/",
    "http://[::ffff:10.0.0.1]/",
    "http://[::ffff:169.254.169.254]/",
    "http://[::ffff:192.168.1.5]/",
    "http://[::ffff:0a00:0001]/",
    "http://[0:0:0:0:0:ffff:10.0.0.1]/",
  ];
  for (const u of privateBlockedUrls) {
    const resShared = sharedDomain.evaluateDomainPolicy(u, emptyPolicy);
    const resPublic = publicDomain.evaluateDomainPolicy(u, emptyPolicy);
    assert.equal(resShared.allowed, false, `Expected default block for ${u}`);
    assert.deepEqual(resPublic, resShared, `public/domain-policy.js mismatch for ${u}`);
  }

  // Public IPs remain allowed
  for (const u of [
    "https://1.1.1.1/",
    "https://8.8.8.8/",
    "http://172.32.0.1/",
    "http://100.63.255.254/",
    "http://100.128.0.1/",
    "https://[2606:4700:4700::1111]/",
  ]) {
    assert.equal(sharedDomain.evaluateDomainPolicy(u, emptyPolicy).allowed, true, `Expected allow for ${u}`);
  }

  // Explicit allowedDomains overrides private & loopback blocks precisely
  const overridePol = {
    blockedDomains: [...sharedDomain.DEFAULT_BLOCKED_DOMAINS],
    allowedDomains: ["192.168.1.1:8080", "10.0.0.1", "127.0.0.1:3456"],
    strictAllowlist: false,
  };
  assert.equal(sharedDomain.evaluateDomainPolicy("http://192.168.1.1:8080/ok", overridePol).allowed, true);
  assert.equal(sharedDomain.evaluateDomainPolicy("http://192.168.1.1:9090/no", overridePol).allowed, false);
  assert.equal(sharedDomain.evaluateDomainPolicy("http://10.0.0.1/ok", overridePol).allowed, true);
  assert.equal(sharedDomain.evaluateDomainPolicy("http://127.0.0.1:3456/ok", overridePol).allowed, true);
  assert.equal(sharedDomain.evaluateDomainPolicy("http://127.0.0.1:9999/no", overridePol).allowed, false);

  // Preserve loopback behavior when blockedDomains is explicitly empty vs default
  assert.equal(sharedDomain.evaluateDomainPolicy("http://127.0.0.1:3000/", emptyPolicy).allowed, true);
  assert.equal(sharedDomain.evaluateDomainPolicy("http://[::1]:3000/", emptyPolicy).allowed, true);
  assert.equal(sharedDomain.evaluateDomainPolicy("http://localhost:3000/", emptyPolicy).allowed, true);
  const defaultPol = sharedDomain.createDefaultDomainPolicy();
  assert.equal(sharedDomain.normalizeDomainRule("::ffff:127.0.0.1"), "127.0.0.1");
  assert.equal(sharedDomain.normalizeDomainRule("0:0:0:0:0:ffff:10.0.0.1"), "10.0.0.1");
  assert.equal(sharedDomain.evaluateDomainPolicy("http://[::ffff:127.0.0.1]/", defaultPol).allowed, false);
  assert.equal(sharedDomain.evaluateDomainPolicy("http://127.0.0.1:3000/", defaultPol).allowed, false);
  assert.equal(sharedDomain.evaluateDomainPolicy("http://[::1]:3000/", defaultPol).allowed, false);
  assert.equal(sharedDomain.evaluateDomainPolicy("http://localhost:3000/", defaultPol).allowed, false);

  // DNS guard on InProcessBrowserServer + caching + explicit allow bypass + NXDOMAIN passthrough
  let lookupCalls = [];
  const dnsMap = {
    "evil-rebind.example": [{ address: "169.254.169.254", family: 4 }],
    "lan-rebind.example": [{ address: "10.0.0.5", family: 4 }],
    "loop-rebind.example": [{ address: "127.0.0.1", family: 4 }],
    "v6-link.example": [{ address: "fe80::1", family: 6 }],
    "public-ok.example": [{ address: "93.184.216.34", family: 4 }],
    "allowed-lan.example": [{ address: "192.168.50.10", family: 4 }],
  };
  const srv = new InProcessBrowserServer(
    "pw",
    { engine: "inprocess", allowedDomains: ["allowed-lan.example"], strictAllowlist: false },
    {
      projectRoot: os.tmpdir(),
      dnsLookup: async (host) => {
        lookupCalls.push(host);
        if (host === "nxdomain.example") {
          const e = new Error("ENOTFOUND");
          e.code = "ENOTFOUND";
          throw e;
        }
        return dnsMap[host] || [{ address: "93.184.216.34", family: 4 }];
      },
    }
  );
  const visitedUrls = [];
  const mockPage = {
    isClosed: () => false,
    url: () => visitedUrls.at(-1) || "about:blank",
    title: async () => "Test",
    async goto(u) {
      visitedUrls.push(u);
    },
    async evaluate(fn, arg) {
      return vm.runInContext(`(${fn.toString()})`, vm.createContext({ Promise }))(arg);
    },
    locator() {
      const locObj = {
        first: () => locObj,
        ariaSnapshot: async () => "",
        async evaluate(fn, arg) {
          return vm.runInContext(`(${fn.toString()})`, vm.createContext({ Promise }))({ id: "el1" }, arg);
        },
      };
      return locObj;
    },
  };
  srv.context = { pages: () => [mockPage], newPage: async () => mockPage, close: async () => {} };
  srv.browser = { isConnected: () => true, close: async () => {} };
  srv.activePage = mockPage;

  for (const host of ["evil-rebind.example", "lan-rebind.example", "loop-rebind.example", "v6-link.example"]) {
    const res = await srv._execSingleTool("browser_navigate", { url: `http://${host}/`, snapshotMode: "none" });
    assert.equal(res.isError, true, `Expected DNS block for ${host}`);
    assert.match(res.content[0].text, /resolves to blocked IP/i);
  }
  assert.equal(visitedUrls.length, 0, "Blocked DNS targets must never reach page.goto");

  // Repeat lookup hits short-TTL cache
  const callsBefore = lookupCalls.filter((h) => h === "evil-rebind.example").length;
  const cachedRes = await srv._execSingleTool("browser_navigate", { url: "http://evil-rebind.example/", snapshotMode: "none" });
  assert.equal(cachedRes.isError, true);
  assert.equal(lookupCalls.filter((h) => h === "evil-rebind.example").length, callsBefore, "DNS verdict should be cached");

  // Explicit allowlist bypasses DNS block
  const allowRes = await srv._execSingleTool("browser_navigate", { url: "http://allowed-lan.example/", snapshotMode: "none" });
  assert.equal(allowRes.isError, false);
  assert.equal(lookupCalls.filter((h) => h === "allowed-lan.example").length, 0);

  // Public DNS & NXDOMAIN proceed naturally to page.goto
  const pubRes = await srv._execSingleTool("browser_navigate", { url: "http://public-ok.example/", snapshotMode: "none" });
  assert.equal(pubRes.isError, false);
  const nxRes = await srv._execSingleTool("browser_navigate", { url: "http://nxdomain.example/", snapshotMode: "none" });
  assert.equal(nxRes.isError, false);

  // browser_evaluate with trailing // comment must not break syntax
  const evalPageRes = await srv._execSingleTool("browser_evaluate", { function: "() => 42 // trailing comment" });
  assert.equal(evalPageRes.content[0].text, "42");
  const evalElRes = await srv._execSingleTool("browser_evaluate", { target: "e1", function: "(el) => el.id // tail" });
  assert.equal(evalElRes.content[0].text, "el1");

  console.log("[PASS] SEC-M1 domain-policy private/link-local IP & DNS guard + evaluate comment fix");
}

// =========================================================================
// 2. SEC-M2: OAuth DCR eviction protection & refresh_token hardening/rotation
// =========================================================================
async function testSecM2OAuthDcrAndRefreshHardening() {
  const reg = await createTestRegistryHub();
  try {
    const devReg = await reg.postJson("/devices/register", { name: "oauth-test-dev" });
    assert.equal(devReg.status, 200);
    const { deviceId, gatewayToken } = devReg.data;

    // 1. Register boundClientA (has active refresh_token) and boundClientB (has active oauth_code)
    const cA = await reg.postJson("/oauth/register", {
      client_name: "Bound Refresh",
      redirect_uris: ["https://example.com/a"],
      token_endpoint_auth_method: "none",
    });
    const cB = await reg.postJson("/oauth/register", {
      client_name: "Bound Code",
      redirect_uris: ["https://example.com/b"],
      token_endpoint_auth_method: "none",
    });
    assert.equal(cA.status, 201);
    assert.equal(cB.status, 201);

    const verifier = "v".repeat(48);
    const challenge = crypto.createHash("sha256").update(verifier).digest("base64url");
    const codeA = await reg.postJson("/oauth/code", {
      client_id: cA.data.client_id,
      device_id: deviceId,
      redirect_uri: "https://example.com/a",
      code_challenge: challenge,
      code_challenge_method: "S256",
    });
    const exA = await reg.postJson("/oauth/exchange", {
      grant_type: "authorization_code",
      code: codeA.data.code,
      client_id: cA.data.client_id,
      redirect_uri: "https://example.com/a",
      code_verifier: verifier,
    });
    assert.equal(exA.status, 200);

    const codeB = await reg.postJson("/oauth/code", {
      client_id: cB.data.client_id,
      device_id: deviceId,
      redirect_uri: "https://example.com/b",
      code_challenge: challenge,
      code_challenge_method: "S256",
    });
    assert.equal(codeB.status, 200);

    // Backdate bound clients so naive created_at pruning would evict them first
    reg.db.prepare("UPDATE oauth_clients SET created_at = 1 WHERE client_id IN (?, ?)").run(
      cA.data.client_id,
      cB.data.client_id
    );

    // Register 205 unbound clients
    for (let i = 0; i < 205; i++) {
      const r = await reg.postJson("/oauth/register", {
        client_name: `Unbound ${i}`,
        redirect_uris: ["https://example.com/u"],
        token_endpoint_auth_method: "none",
      });
      assert.equal(r.status, 201);
    }

    const totalClients = reg.db.prepare("SELECT COUNT(*) AS c FROM oauth_clients").get().c;
    assert.ok(totalClients <= 200, `Expected oauth_clients capped <= 200, got ${totalClients}`);
    const aliveA = reg.db.prepare("SELECT 1 FROM oauth_clients WHERE client_id = ?").get(cA.data.client_id);
    const aliveB = reg.db.prepare("SELECT 1 FROM oauth_clients WHERE client_id = ?").get(cB.data.client_id);
    assert.ok(aliveA, "Bound client with active refresh_token must NOT be evicted");
    assert.ok(aliveB, "Bound client with active oauth_code must NOT be evicted");

    // 2. When all 200 clients are bound, registering 201st returns 503 without evicting
    const futureExp = Date.now() + 3600_000;
    const allClients = reg.db.prepare("SELECT client_id FROM oauth_clients").all();
    const insCode = reg.db.prepare(
      "INSERT OR IGNORE INTO oauth_codes (code, client_id, device_id, redirect_uri, code_challenge, code_challenge_method, scope, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
    );
    for (let i = 0; i < allClients.length; i++) {
      insCode.run(`code_pin_${i}`, allClients[i].client_id, deviceId, "https://example.com/u", challenge, "S256", "mcp:tools", futureExp);
    }
    const overflowRes = await reg.postJson("/oauth/register", {
      client_name: "Overflow",
      redirect_uris: ["https://example.com/o"],
      token_endpoint_auth_method: "none",
    });
    assert.equal(overflowRes.status, 503);
    assert.equal(reg.db.prepare("SELECT COUNT(*) AS c FROM oauth_clients").get().c, 200);

    // 3. Public DCR refresh_token rotation & replay rejection
    const oldRtA = exA.data.refresh_token;
    const refA = await reg.postJson("/oauth/exchange", {
      grant_type: "refresh_token",
      refresh_token: oldRtA,
    });
    assert.equal(refA.status, 200);
    assert.ok(refA.data.refresh_token && refA.data.refresh_token !== oldRtA, "refresh_token must rotate");
    const replayA = await reg.postJson("/oauth/exchange", {
      grant_type: "refresh_token",
      refresh_token: oldRtA,
    });
    assert.equal(replayA.status, 400);
    assert.equal(replayA.data.error, "invalid_grant");

    // 4. Evicted/missing dcr_ client fails closed with 401 invalid_client
    reg.db.prepare("DELETE FROM oauth_codes WHERE client_id = ?").run(cA.data.client_id);
    reg.db.prepare("DELETE FROM oauth_clients WHERE client_id = ?").run(cA.data.client_id);
    const missingCliRes = await reg.postJson("/oauth/exchange", {
      grant_type: "refresh_token",
      refresh_token: refA.data.refresh_token,
    });
    assert.equal(missingCliRes.status, 401);
    assert.equal(missingCliRes.data.error, "invalid_client");

    // 5. Static device client_credentials refresh_token requires client_secret & rotates
    const ccRes = await reg.postJson("/oauth/exchange", {
      grant_type: "client_credentials",
      client_id: deviceId,
      client_secret: gatewayToken,
    });
    assert.equal(ccRes.status, 200);
    const ccMissing = await reg.postJson("/oauth/exchange", {
      grant_type: "refresh_token",
      refresh_token: ccRes.data.refresh_token,
    });
    assert.equal(ccMissing.status, 401);
    const ccWrong = await reg.postJson("/oauth/exchange", {
      grant_type: "refresh_token",
      refresh_token: ccRes.data.refresh_token,
      client_id: deviceId,
      client_secret: "wrong-gateway-token",
    });
    assert.equal(ccWrong.status, 401);
    const ccOk = await reg.postJson("/oauth/exchange", {
      grant_type: "refresh_token",
      refresh_token: ccRes.data.refresh_token,
      client_id: deviceId,
      client_secret: gatewayToken,
    });
    assert.equal(ccOk.status, 200);
    assert.notEqual(ccOk.data.refresh_token, ccRes.data.refresh_token);
    const ccReplay = await reg.postJson("/oauth/exchange", {
      grant_type: "refresh_token",
      refresh_token: ccRes.data.refresh_token,
      client_id: deviceId,
      client_secret: gatewayToken,
    });
    assert.equal(ccReplay.status, 400);
  } finally {
    reg.cleanup();
  }
  console.log("[PASS] SEC-M2 OAuth DCR bound-client eviction protection & refresh_token hardening/rotation");
}

// =========================================================================
// 3. SEC-M3 & LOW-01 ~ LOW-04: Worker security headers, CSRF, CSP, rate limit
// =========================================================================
async function testSecM3AndWorkerLowFixes() {
  const reg = await createTestRegistryHub();
  const { default: worker } = await import("../worker/index.mjs");
  const regStub = new Proxy(reg.hub, {
    get(target, prop) {
      if (prop === "fetch") {
        return (req, init) => target.fetch(req instanceof Request ? req : new Request(req, init));
      }
      const val = target[prop];
      return typeof val === "function" ? val.bind(target) : val;
    },
  });
  const env = {
    ...reg.env,
    REGISTRY_HUB: {
      idFromName: () => "global",
      get: () => regStub,
    },
    RELAY_HUB: {
      idFromName: (id) => id,
      get: () => ({ fetch: async () => new Response("ok"), kickUi: async () => {} }),
    },
  };
  try {
    // jsonRes defaults Cache-Control: no-store and allows override
    assert.equal(jsonRes({ a: 1 }).headers.get("Cache-Control"), "no-store");
    assert.equal(jsonRes({ a: 1 }, 200, { "Cache-Control": "public, max-age=60" }).headers.get("Cache-Control"), "public, max-age=60");

    // checkSameOrigin Referer fallback
    const u = new URL("https://hub.example.com/api/admin/devices");
    assert.equal(checkSameOrigin(new Request(u, { headers: { Referer: "https://hub.example.com/page" } }), u), true);
    assert.equal(checkSameOrigin(new Request(u, { headers: { Referer: "https://evil.example.com/page" } }), u), false);
    assert.equal(checkSameOrigin(new Request(u, { headers: { Referer: "not a url" } }), u), false);

    // HSTS only on https:
    const httpsHealth = await worker.fetch(new Request("https://hub.example.com/health"), env);
    assert.equal(httpsHealth.headers.get("Strict-Transport-Security"), "max-age=31536000; includeSubDomains");
    assert.equal(httpsHealth.headers.get("Cache-Control"), "no-store");
    const httpHealth = await worker.fetch(new Request("http://127.0.0.1:8787/health"), env);
    assert.equal(httpHealth.headers.get("Strict-Transport-Security"), null);

    // /favicon.ico CSP
    const fav = await worker.fetch(new Request("https://hub.example.com/favicon.ico"), env);
    assert.equal(fav.headers.get("Content-Security-Policy"), "default-src 'none'; sandbox");
    assert.equal(fav.headers.get("Strict-Transport-Security"), "max-age=31536000; includeSubDomains");

    // POST /oauth/authorize cross-origin rejected with 403 and strict CSP (no unsafe-inline)
    const crossAuth = await worker.fetch(
      new Request("https://hub.example.com/oauth/authorize", {
        method: "POST",
        headers: { Origin: "https://evil.example.com", "Content-Type": "application/x-www-form-urlencoded" },
        body: "decision=deny",
      }),
      env
    );
    assert.equal(crossAuth.status, 403);
    const csp = crossAuth.headers.get("Content-Security-Policy") || "";
    assert.ok(!csp.includes("unsafe-inline"), `Unexpected unsafe-inline in CSP: ${csp}`);
    assert.equal(crossAuth.headers.get("Cache-Control"), "no-store");

    // OAuth 302 deny redirect includes Cache-Control: no-store & BASE_SECURITY_HEADERS
    const cli = await reg.postJson("/oauth/register", {
      client_name: "RedirTest",
      redirect_uris: ["https://example.com/cb"],
      token_endpoint_auth_method: "none",
    });
    const denyRes = await worker.fetch(
      new Request("https://hub.example.com/oauth/authorize", {
        method: "POST",
        headers: { Origin: "https://hub.example.com", "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          decision: "deny",
          client_id: cli.data.client_id,
          redirect_uri: "https://example.com/cb",
          code_challenge: "c".repeat(43),
          code_challenge_method: "S256",
        }),
      }),
      env
    );
    assert.equal(denyRes.status, 302);
    assert.equal(denyRes.headers.get("Cache-Control"), "no-store");
    assert.equal(denyRes.headers.get("X-Content-Type-Options"), "nosniff");
    assert.equal(denyRes.headers.get("Referrer-Policy"), "no-referrer");
    assert.equal(denyRes.headers.get("Strict-Transport-Security"), "max-age=31536000; includeSubDomains");

    // Admin routes: Cache-Control: no-store + change-password rate limit bucket auth_fail:${ip}
    const { pwVersion } = await reg.hub.getAdminPwVersion();
    const cookieVal = await createSessionCookie(
      { role: "admin", pwVersion, exp: Date.now() + 3600_000 },
      env.SESSION_SECRET
    );
    const adminHeaders = {
      Origin: "https://hub.example.com",
      Cookie: `gemini_mcp_session=${encodeURIComponent(cookieVal)}`,
      "CF-Connecting-IP": "198.51.100.7",
    };

    const devListRes = await worker.fetch(
      new Request("https://hub.example.com/api/admin/devices", { headers: adminHeaders }),
      env
    );
    assert.equal(devListRes.status, 200);
    assert.equal(devListRes.headers.get("Cache-Control"), "no-store");

    for (let i = 0; i < 10; i++) {
      const r = await worker.fetch(
        new Request("https://hub.example.com/api/admin/change-password", {
          method: "POST",
          headers: { ...adminHeaders, "Content-Type": "application/json" },
          body: JSON.stringify({ currentPassword: "wrong-password", newPassword: "NewStrongPassword!1" }),
        }),
        env
      );
      assert.equal(r.status, 403);
      assert.equal(r.headers.get("Cache-Control"), "no-store");
    }
    const rlRes = await worker.fetch(
      new Request("https://hub.example.com/api/admin/change-password", {
        method: "POST",
        headers: { ...adminHeaders, "Content-Type": "application/json" },
        body: JSON.stringify({ currentPassword: "wrong-password", newPassword: "NewStrongPassword!1" }),
      }),
      env
    );
    assert.equal(rlRes.status, 429);

    // After resetting bucket (e.g. window elapsed), valid change-password returns 200 & resets bucket
    await reg.hub.resetRateLimitRpc("auth_fail:198.51.100.7");
    const okChg = await worker.fetch(
      new Request("https://hub.example.com/api/admin/change-password", {
        method: "POST",
        headers: { ...adminHeaders, "Content-Type": "application/json" },
        body: JSON.stringify({ currentPassword: "AdminPassword!234", newPassword: "NewStrongPassword!1" }),
      }),
      env
    );
    assert.equal(okChg.status, 200);
    assert.equal(okChg.headers.get("Cache-Control"), "no-store");

    // public/_headers assertions
    const headersTxt = await fs.readFile(path.join(ROOT, "public", "_headers"), "utf-8");
    const rootBlock = headersTxt.slice(headersTxt.indexOf("/\n"), headersTxt.indexOf("/index.html"));
    const indexBlock = headersTxt.slice(headersTxt.indexOf("/index.html"), headersTxt.indexOf("/*.css"));
    const cssBlock = headersTxt.slice(headersTxt.indexOf("/*.css"), headersTxt.indexOf("/*.js"));
    const jsBlock = headersTxt.slice(headersTxt.indexOf("/*.js"));
    for (const blk of [rootBlock, indexBlock, cssBlock, jsBlock]) {
      assert.ok(blk.includes("Strict-Transport-Security: max-age=31536000; includeSubDomains"));
    }
    for (const blk of [cssBlock, jsBlock]) {
      assert.ok(blk.includes("Referrer-Policy: same-origin"));
      assert.ok(blk.includes("X-Frame-Options: DENY"));
    }

    // Worker index.mjs no dead unsafe-inline CSP branch
    const idxSrc = await fs.readFile(path.join(ROOT, "worker", "index.mjs"), "utf-8");
    assert.ok(!idxSrc.includes("unsafe-inline"));
    assert.ok(!idxSrc.includes("allowExternalFormRedirect"));
  } finally {
    reg.cleanup();
  }
  console.log("[PASS] SEC-M3 & LOW-01~04 Worker HSTS, no-store, CSRF, CSP, rate limit & _headers");
}

// =========================================================================
// 4. LOW-05: URL cred redaction, log redaction + 0o600, stdio stderr redaction, OCR safe env
// =========================================================================
async function testLow05ClientRedactionAndSafeEnv() {
  // URL embedded credentials redaction
  const redactedUrl = redactSensitiveText("connect https://alice:supersecret@example.com/api");
  assert.equal(redactedUrl, "connect https://alice:[REDACTED]@example.com/api");
  assert.equal(redactSensitiveText(redactedUrl), redactedUrl, "URL redaction must be idempotent");
  assert.equal(
    redactSensitiveText("postgres://admin:p:a:s:s@db.internal:5432/app"),
    "postgres://admin:[REDACTED]@db.internal:5432/app"
  );
  assert.equal(redactSensitiveText("mailto:user@example.com"), "mailto:user@example.com");
  assert.equal(redactSensitiveText("https://example.com/@user/post"), "https://example.com/@user/post");
  assert.equal(redactSensitiveText("https://user:${PASS}@example.com"), "https://user:${PASS}@example.com");

  // OCR uses buildSafeChildEnv()
  const ocrSrc = await fs.readFile(path.join(ROOT, "client", "ocr.mjs"), "utf-8");
  assert.ok(ocrSrc.includes("buildSafeChildEnv()"));
  assert.ok(!ocrSrc.includes("...process.env"));

  // setupLogFile redacts secrets & uses mode 0o600
  const idxSrc = await fs.readFile(path.join(ROOT, "client", "index.mjs"), "utf-8");
  assert.match(idxSrc, /openSync\(resolved,\s*"a",\s*0o600\)/);
  await withTempDir("gmh-b2-log-", async (dir) => {
    const logPath = path.join(dir, "client.log");
    const logger = setupLogFile(logPath);
    try {
      console.log("leak test sk-proj-0123456789abcdefghij https://bob:topsecret@api.example.com");
    } finally {
      logger.close();
    }
    const content = await fs.readFile(logPath, "utf-8");
    assert.ok(!content.includes("sk-proj-0123456789abcdefghij"));
    assert.ok(!content.includes("topsecret"));
    assert.ok(content.includes("[REDACTED]"));
    if (process.platform !== "win32") {
      const st = await fs.stat(logPath);
      assert.equal(st.mode & 0o777, 0o600);
    }
  });

  // StdioMcpServer stderr redaction
  const capturedErr = [];
  const origErr = console.error;
  console.error = (...args) => capturedErr.push(args.join(" "));
  const inlineSrv = `
    process.stderr.write("err sk-proj-0123456789abcdefghij https://carol:mysecret@host.test\\n");
    const rl = require("node:readline").createInterface({ input: process.stdin });
    rl.on("line", (line) => {
      const msg = JSON.parse(line);
      if (msg.method === "initialize") process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: {} }) + "\\n");
      if (msg.method === "tools/list") process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { tools: [] } }) + "\\n");
    });
  `;
  const stdioSrv = new StdioMcpServer("stderr_test", {
    transport: "stdio",
    command: "node",
    args: ["-e", inlineSrv],
  });
  try {
    await stdioSrv.ensureStarted();
    await waitFor(() => capturedErr.length > 0, 2000);
  } finally {
    console.error = origErr;
    await stdioSrv.stop();
  }
  const joinedErr = capturedErr.join("\n");
  assert.ok(!joinedErr.includes("sk-proj-0123456789abcdefghij"), `Secret leaked in stderr: ${joinedErr}`);
  assert.ok(!joinedErr.includes("mysecret"), `URL cred leaked in stderr: ${joinedErr}`);
  assert.ok(joinedErr.includes("[REDACTED]"));

  console.log("[PASS] LOW-05 URL cred redaction, log redaction/0o600, stdio stderr redaction & OCR safe env");
}

// =========================================================================
// 5. PERF-P0a & DOC-D1: Console CSS/HTML/JS perf & UI policy drift checks
// =========================================================================
async function testConsolePerfAndPolicyDrift() {
  const cssTxt = await fs.readFile(path.join(ROOT, "public", "console.css"), "utf-8");
  assert.ok(cssTxt.includes("contain-intrinsic-size: auto 3.5rem;"));
  assert.ok(!cssTxt.includes("auto none auto"));

  const htmlTxt = await fs.readFile(path.join(ROOT, "public", "index.html"), "utf-8");
  for (const mod of ["/console-api.js", "/console-diffs.js", "/domain-policy.js"]) {
    assert.ok(htmlTxt.includes(`<link rel="modulepreload" href="${mod}" />`), `Missing modulepreload for ${mod}`);
  }
  assert.match(htmlTxt, /<option value="http" selected>/);

  const consoleSrc = await fs.readFile(path.join(ROOT, "public", "console.js"), "utf-8");
  assert.ok(!consoleSrc.includes("extServerNote"));
  assert.ok(!consoleSrc.includes("isValidTaskGrant("));
  assert.ok(!consoleSrc.includes("void el.offsetWidth"));
  assert.ok(!consoleSrc.includes("void highlight.offsetWidth"));
  assert.ok(!consoleSrc.includes("点击「重连」"));

  // Dynamic DOM tests with createConsoleHarness
  const devices = [{ device_id: "dev_b2", name: "B2 Dev", gateway_token: "tok_b2" }];
  let wsRef = null;
  let inFlightCmdFetches = 0;
  let maxConcurrentCmdFetches = 0;
  let totalCmdFetches = 0;

  const commands = Array.from({ length: 12 }, (_, i) => ({
    id: `cmd_${i}`,
    command: `echo ${i}`,
    status: "ok",
    stdout_preview: "short",
    has_full_output: true,
    created_at: 1700000000000 + i,
  }));

  const makeMetrics = (succeeded) => ({
    version: 1,
    windowScope: "do_sqlite_bounded",
    persisted: true,
    windowStartedAt: 1700000000000,
    autoLowRisk: {
      denominator: 4,
      succeeded,
      failed: 4 - succeeded,
      escalatedReceipt: 0,
      pending: 0,
      rejected: 0,
      error: 0,
      excludedUnknownRisk: 0,
      excludedElevatedRisk: 0,
      excludedBatch: 0,
      rate: succeeded / 4,
    },
    approvalDecisions: {
      approved: 0,
      approvedWithTaskGrant: 0,
      rejected: 0,
      withdrawn: 0,
      expired: 0,
      systemRejected: 0,
      total: 0,
    },
    requests: {
      initial: 4,
      approvalFetch: 0,
      grantReuse: 0,
      polling: 0,
      discovery: 0,
      total: 4,
    },
    exclusions: [],
    taskLevelMetrics: { available: false, reason: "no_reliable_task_id" },
  });

  const harness = await createConsoleHarness({
    WebSocketImpl: class extends FakeConsoleWs {
      constructor(url) {
        super(url);
        wsRef = this;
      }
    },
    fetchImpl: async (rawUrl) => {
      const u = String(rawUrl);
      if (u === "/api/admin/devices") return makeJsonRes({ devices });
      if (u.includes("/commands/")) {
        totalCmdFetches++;
        inFlightCmdFetches++;
        if (inFlightCmdFetches > maxConcurrentCmdFetches) maxConcurrentCmdFetches = inFlightCmdFetches;
        await new Promise((r) => setTimeout(r, 25));
        inFlightCmdFetches--;
        const id = u.split("/commands/")[1];
        return makeJsonRes({ command: { id, command: `echo ${id}`, stdout: "FULL_OUT_" + id, stderr: "", status: "ok" } });
      }
      return makeJsonRes({
        device: devices[0],
        state: {
          mode: "auto",
          online: true,
          workspaces: [],
          approvals: [],
          commands,
          diffs: [],
          automationMetrics: makeMetrics(2),
          externalServersState: [
            { serverId: "ego", enabled: true, transport: "stdio", builtinEngine: "ego", readOnlyConfig: true, status: "running", activeTools: 1, totalTools: 1 },
            { serverId: "local_stdio", enabled: true, transport: "stdio", status: "running", activeTools: 1, totalTools: 1 },
            { serverId: "pw", enabled: true, transport: "stdio", isBuiltinBrowser: true, builtinEngine: "playwright", status: "running", activeTools: 1, totalTools: 1 },
            { serverId: "remote_http", enabled: true, transport: "http", url: "https://example.com/mcp", status: "running", activeTools: 1, totalTools: 1 },
          ],
          taskGrant: {
            id: "tg_tick_test",
            tag: "tick00001234",
            tool: "remote_http__read",
            remaining: 2,
            expiresAt: Date.now() + 90_000,
          },
        },
      });
    },
  });
  try {
    const doc = harness.doc;
    await harness.mount("batch2-console");
    await waitFor(() => wsRef !== null && wsRef.readyState === 1, 2000);
    await flushMicrotasks();

    // 1. automationMetrics-only patch updates rate without re-rendering unrelated command list
    const cmdList = doc.getElementById("cmdList");
    const markerChild = cmdList.children[0];
    markerChild._b2Sentinel = true;
    wsRef.emitMessage({ type: "patch", deviceId: "dev_b2", automationMetrics: makeMetrics(3) });
    await flushMicrotasks();
    assert.equal(doc.getElementById("metricsLowRiskRate").textContent, "75.0%");
    assert.equal(cmdList.children[0]._b2Sentinel, true, "metrics-only patch must not re-render unrelated lists");

    // 2. btnToggleAllCmd expand-all limits detail fetches to concurrency <= 4
    const toggleAll = doc.getElementById("btnToggleAllCmd");
    assert.equal(toggleAll.getAttribute("aria-expanded"), "false");
    await toggleAll.dispatchEvent({ type: "click" });
    await waitFor(() => totalCmdFetches === 12 && inFlightCmdFetches === 0, 3000);
    assert.ok(maxConcurrentCmdFetches <= 4, `Expected max concurrent command fetches <= 4, got ${maxConcurrentCmdFetches}`);
    assert.equal(toggleAll.getAttribute("aria-expanded"), "true");

    // 3. DOC-D1 external server row button states
    const findSrvBtn = (srvId, action) => {
      const buttons = doc.getElementById("extServerList").querySelectorAll("button");
      for (let i = 0; i < buttons.length; i++) {
        const b = buttons[i];
        if (b.dataset?.srvId === srvId && b.dataset?.srvAction === action) return b;
      }
      return null;
    };
    assert.equal(findSrvBtn("ego", "reload")?.disabled, true, "ego reloadBtn must be disabled");
    assert.equal(findSrvBtn("ego", "delete")?.disabled, true, "ego delBtn must be disabled");
    assert.equal(findSrvBtn("local_stdio", "delete")?.disabled, true, "stdio delBtn must be disabled");
    assert.equal(findSrvBtn("pw", "delete")?.disabled, true, "builtin browser delBtn must be disabled");
    assert.equal(findSrvBtn("remote_http", "reload")?.disabled, false, "http reloadBtn must be enabled");
    assert.equal(findSrvBtn("remote_http", "delete")?.disabled, false, "http delBtn must be enabled");

    // DOC-D1 add dialog defaults to http & disables stdio option
    const trSel = doc.getElementById("extSrvTransport");
    let stdioOptDisabled = null;
    trSel.querySelector = (sel) => {
      if (sel === 'option[value="stdio"]') {
        return {
          get disabled() {
            return stdioOptDisabled;
          },
          set disabled(v) {
            stdioOptDisabled = v;
          },
        };
      }
      return null;
    };
    doc.getElementById("extServerForm").reset = () => {};
    await doc.getElementById("btnAddExtServer").dispatchEvent({ type: "click" });
    assert.equal(trSel.value, "http", "New server transport must default to http");
    assert.equal(stdioOptDisabled, true, "stdio option must be disabled when creating a new server");
    assert.equal(doc.getElementById("extSrvApproval").value, "auto", "New server approval must default to auto");
    await doc.getElementById("btnCancelExtSrvDialog").dispatchEvent({ type: "click" });

    // Edit existing legacy local_stdio server with missing approvalPolicy -> reflects backend effective 'bypass' view (matching mcp-hub.mjs getEffectivePolicyName)
    const editStdioBtn = findSrvBtn("local_stdio", "edit");
    await doc.getElementById("extServerList").dispatchEvent({ type: "click", target: editStdioBtn });
    assert.equal(trSel.value, "stdio");
    assert.equal(trSel.disabled, true);
    assert.equal(stdioOptDisabled, false);
    assert.equal(doc.getElementById("extSrvApproval").value, "bypass", "Legacy server without approvalPolicy must display backend effective bypass view");

    // Verify taskGrantBar 1s tick only updates #taskGrantExpires without rewriting #taskGrantTool
    const toolEl = doc.getElementById("taskGrantTool");
    let toolWrites = 0;
    const origToolText = toolEl.textContent;
    Object.defineProperty(toolEl, "textContent", {
      configurable: true,
      get: () => origToolText,
      set: () => {
        toolWrites++;
      },
    });
    const expEl = doc.getElementById("taskGrantExpires");
    const expBefore = expEl.textContent;
    await new Promise((r) => setTimeout(r, 1150));
    assert.equal(toolWrites, 0, "taskGrantBar 1s tick must not rewrite #taskGrantTool");
    assert.notEqual(expEl.textContent, expBefore, "taskGrantBar 1s tick must update countdown text");
  } finally {
    await harness.doc.getElementById("btnLogout")?.dispatchEvent({ type: "click" }).catch(() => {});
    if (wsRef) {
      wsRef.onclose = null;
      wsRef.close();
    }
    harness.restore();
  }

  console.log(`[PASS] PERF-P0a & DOC-D1 console perf (maxCmdConc=${maxConcurrentCmdFetches}/12) & UI policy alignment`);
}

// =========================================================================
// 6. PERF-P0b & P1: grep early-stop proof, fs-index true LRU & O(1) delete, file-tx BOM/SHA
// =========================================================================
async function testClientHotPathsProof() {
  // 6a. runGrepSearch early-stop proof
  await withTempDir("gmh-b2-grep-", async (dir) => {
    const ws = path.join(dir, "ws");
    await fs.mkdir(ws, { recursive: true });
    for (let i = 0; i < 200; i++) {
      await fs.writeFile(path.join(ws, `f_${String(i).padStart(3, "0")}.txt`), `line NEEDLE_${i}\n`, "utf-8");
    }
    const state = { mode: "auto", workspaces: [{ path: ws, enabled: true, readOnly: false }] };
    // First call warms the index (misses cleared after eviction via fresh index or second search on uncached files)
    const idxMgr = (await import("../client/fs-index.mjs")).fsIndexManager;
    await idxMgr.getIndexedFilesForSubpath([ws], ws);
    idxMgr._clearText();

    let openCount = 0;
    const origOpen = fs.open;
    fs.open = async (...args) => {
      openCount++;
      return await origOpen.apply(fs, args);
    };
    let res;
    try {
      res = await executeTool("grep_search", { path: ".", pattern: "NEEDLE_", max_results: 2 }, state);
    } finally {
      fs.open = origOpen;
    }
    assert.equal(res.ok, true);
    assert.ok(res.text.includes("max_results"));
    assert.ok(openCount <= 32, `Expected early-stop fs.open <= 32 of 200 files, got ${openCount}`);
    console.log(`[PASS] PERF-P0b runGrepSearch early-stop opened ${openCount}/200 files`);
  });

  // 6b. fs-index true LRU promotion + O(1) single-file delete proof
  await withTempDir("gmh-b2-lru-", async (dir) => {
    const mgr = new WorkspaceFsIndexManager();
    const chunk = "x".repeat(210 * 1024); // ~210 KiB (<256 KiB single cap; 29 fit in 6 MiB)
    for (let i = 0; i < 29; i++) {
      mgr.putCachedTextDirect(path.join(dir, `k${i}.txt`), chunk);
    }
    // Promote k0 via getCachedTextDirect (should move k0 to MRU end!)
    assert.ok(mgr.getCachedTextDirect(path.join(dir, "k0.txt")) !== null);
    // Insert k29 to force eviction of the least-recently-used entry (k1, NOT k0!)
    mgr.putCachedTextDirect(path.join(dir, "k29.txt"), chunk);
    assert.ok(mgr.getCachedTextDirect(path.join(dir, "k0.txt")) !== null, "Promoted k0 must remain cached (true LRU)");
    assert.equal(mgr.getCachedTextDirect(path.join(dir, "k1.txt")), null, "Least recently used k1 must be evicted");

    // Verify single-file notifyDelete does NOT iterate idx.files
    const fA = path.join(dir, "a.txt");
    const fB = path.join(dir, "b.txt");
    await fs.writeFile(fA, "aaa", "utf-8");
    await fs.writeFile(fB, "bbb", "utf-8");
    await mgr.getIndexedFilesForSubpath([dir], dir);
    const rootIdx = [...mgr.roots.values()][0];
    let iterCalls = 0;
    const origIter = rootIdx.files[Symbol.iterator].bind(rootIdx.files);
    rootIdx.files[Symbol.iterator] = () => {
      iterCalls++;
      return origIter();
    };
    mgr.notifyDelete(fA);
    assert.equal(rootIdx.files.has("a.txt"), false);
    assert.equal(iterCalls, 0, "Single-file notifyDelete must not iterate rootIdx.files");
    mgr.stopAll();
    console.log("[PASS] PERF-P1 fs-index true LRU promotion & O(1) single-file delete");
  });

  // 6c. file-tx assertExpectedSha256 return value & decodeStrictUtf8 BOM preservation
  await withTempDir("gmh-b2-ftx-", async (dir) => {
    const ws = path.join(dir, "ws");
    const chk = path.join(dir, "chk");
    await fs.mkdir(ws, { recursive: true });
    await fs.mkdir(chk, { recursive: true });
    const sampleBuf = Buffer.from("hello-sha256", "utf-8");
    const expectedHex = crypto.createHash("sha256").update(sampleBuf).digest("hex");
    assert.equal(assertExpectedSha256(sampleBuf, expectedHex, "sample.txt"), expectedHex);
    assert.equal(assertExpectedSha256(sampleBuf, "", "sample.txt"), null);

    // UTF-8 BOM preservation on edit_file
    const bomFile = path.join(ws, "bom.txt");
    const bomPrefix = Buffer.from([0xef, 0xbb, 0xbf]);
    await fs.writeFile(bomFile, Buffer.concat([bomPrefix, Buffer.from("alpha\nbeta\n", "utf-8")]));
    const state = { mode: "auto", workspaces: [{ path: ws, enabled: true, readOnly: false }], checkpointsDir: chk };
    const editRes = await executeTool("edit_file", { path: "bom.txt", target: "beta", replacement: "BETA" }, state);
    assert.equal(editRes.ok, true);
    const afterBuf = await fs.readFile(bomFile);
    assert.equal(afterBuf.subarray(0, 3).equals(bomPrefix), true, "Leading UTF-8 BOM must be preserved");
    assert.equal(afterBuf.subarray(3).toString("utf-8"), "alpha\nBETA\n");

    // Invalid UTF-8 rejected cleanly
    const badFile = path.join(ws, "bad.txt");
    await fs.writeFile(badFile, Buffer.from([0xff, 0xfe, 0x61, 0x62]));
    await assert.rejects(
      () => executeTool("edit_file", { path: "bad.txt", target: "a", replacement: "b" }, state),
      /not valid UTF-8/i
    );
    console.log("[PASS] PERF-P1 file-tx assertExpectedSha256 reuse & strict UTF-8 BOM preservation");
  });
}

// =========================================================================
// 7. DEAD CODE CLEANUP VERIFICATION
// =========================================================================
async function testDeadCodeRemoved() {
  const uiExists = await fs.access(path.join(ROOT, "worker", "ui.mjs")).then(() => true, () => false);
  assert.equal(uiExists, false, "worker/ui.mjs should be deleted");

  const checks = [
    ["client/tools.mjs", "function appendChunkBounded("],
    ["public/console.js", "function isValidTaskGrant("],
    ["worker/relay-audit.mjs", "truncateStringForJsonUtf8Bytes"],
    ["worker/relay-audit.mjs", "utf8ByteLength"],
    ["client/ego-browser.mjs", "sanitizeEgoArgsForLog"],
    ["client/local-authority.mjs", "parseLocalBooleanOption"],
    ["client/mcp-hub.mjs", "export async function loadServersConfig"],
    ["client/path-locks.mjs", "getActivePathLockCount"],
  ];
  for (const [rel, needle] of checks) {
    const txt = await fs.readFile(path.join(ROOT, rel), "utf-8");
    assert.equal(txt.includes(needle), false, `Dead code '${needle}' should be removed from ${rel}`);
  }
  console.log("[PASS] Dead code cleanup verified (8/8 items removed)");
}

async function main() {
  await testSecM1DomainPolicyAndDnsGuard();
  await testSecM2OAuthDcrAndRefreshHardening();
  await testSecM3AndWorkerLowFixes();
  await testLow05ClientRedactionAndSafeEnv();
  await testConsolePerfAndPolicyDrift();
  await testClientHotPathsProof();
  await testDeadCodeRemoved();
  console.log("\nALL BATCH 2 HARDENING & PERF REGRESSION TESTS PASSED!");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
