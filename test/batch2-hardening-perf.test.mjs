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

    // Unauthenticated GET /api/auth/session returns 200 { authenticated: false } with no-store; /api/admin/devices stays 401
    const unauthSessionRes = await worker.fetch(
      new Request("https://hub.example.com/api/auth/session"),
      env
    );
    assert.equal(unauthSessionRes.status, 200);
    assert.equal(unauthSessionRes.headers.get("Cache-Control"), "no-store");
    assert.equal(unauthSessionRes.headers.get("X-Content-Type-Options"), "nosniff");
    assert.equal(unauthSessionRes.headers.get("Referrer-Policy"), "no-referrer");
    const unauthSessionJson = await unauthSessionRes.json();
    assert.deepEqual(unauthSessionJson, { authenticated: false });
    assert.deepEqual(Object.keys(unauthSessionJson), ["authenticated"]);

    const badCookieSessionRes = await worker.fetch(
      new Request("https://hub.example.com/api/auth/session", {
        headers: { Cookie: "gemini_mcp_session=invalid.tampered.token" },
      }),
      env
    );
    assert.equal(badCookieSessionRes.status, 200);
    assert.deepEqual(await badCookieSessionRes.json(), { authenticated: false });

    const unauthDevListRes = await worker.fetch(
      new Request("https://hub.example.com/api/admin/devices"),
      env
    );
    assert.equal(unauthDevListRes.status, 401);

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

    const authSessionRes = await worker.fetch(
      new Request("https://hub.example.com/api/auth/session", { headers: adminHeaders }),
      env
    );
    assert.equal(authSessionRes.status, 200);
    assert.equal(authSessionRes.headers.get("Cache-Control"), "no-store");
    const authSessionJson = await authSessionRes.json();
    assert.deepEqual(authSessionJson, { authenticated: true });
    assert.deepEqual(Object.keys(authSessionJson), ["authenticated"]);

    const postSessionRes = await worker.fetch(
      new Request("https://hub.example.com/api/auth/session", {
        method: "POST",
        headers: adminHeaders,
      }),
      env
    );
    assert.equal(postSessionRes.status, 404);

    // Old pwVersion cookie must fail closed on /api/auth/session (reuses requireAdmin)
    const staleCookieVal = await createSessionCookie(
      { role: "admin", pwVersion: pwVersion - 1, exp: Date.now() + 3600_000 },
      env.SESSION_SECRET
    );
    const staleSessionRes = await worker.fetch(
      new Request("https://hub.example.com/api/auth/session", {
        headers: { Cookie: `gemini_mcp_session=${encodeURIComponent(staleCookieVal)}` },
      }),
      env
    );
    assert.equal(staleSessionRes.status, 200);
    assert.deepEqual(await staleSessionRes.json(), { authenticated: false });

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

async function testCredentialHashingMigrationAndReadonlyDefault() {
  // Ensure cloudflare:workers loader is registered via mock-relay-do helper
  const freshRo = await createTestRelayHub({ deviceId: "dev_ro_fresh", mode: null });
  const persistedAuto = await createTestRelayHub({ deviceId: "dev_persist_auto", mode: "auto" });
  const { RegistryHub } = await import("../worker/registry-do.mjs");
  const { default: worker } = await import("../worker/index.mjs");
  const { sha256Base64Url } = await import("../worker/crypto.mjs");
  const { DEFAULT_GATEWAY_MODE } = await import("../shared/operation-policy.mjs");

  assert.equal(DEFAULT_GATEWAY_MODE, "readonly");

  // --- A. Fail-closed ReadOnly default vs persisted mode survival ---
  try {
    assert.equal(freshRo.hub._getKv("mode"), undefined, "kv.mode must be unset in fresh DO test");
    assert.equal(freshRo.hub._getMetaPatch().mode, "readonly");
    assert.equal((await freshRo.hub.getStateSnapshot()).mode, "readonly");
    const wr = await freshRo.hub.mcpCall("write_file", { path: "blocked.txt", content: "nope" });
    assert.equal(wr.isError, true);
    assert.match(wr.content[0].text, /READ-ONLY LOCKED/i);
    const rb = await freshRo.hub.rollbackCheckpoint("chk_123456");
    assert.equal(rb.status, 403);
    assert.match(rb.error, /READ-ONLY LOCKED/i);
    const extRo = await freshRo.hub.reloadExternalServer("");
    assert.equal(extRo.status, 403);
    assert.match(extRo.error, /readonly mode/i);

    persistedAuto.reload();
    assert.equal((await persistedAuto.hub.getStateSnapshot()).mode, "auto", "Persisted auto mode must survive reload");
  } finally {
    freshRo.cleanup();
    persistedAuto.cleanup();
  }

  // --- B. Legacy v3 plaintext SQLite -> v4 automatic migration ---
  const v3Db = new DatabaseSync(":memory:");
  const v3Sql = createSqliteWrapper(v3Db);
  const randTok = (p) => `${p}_${crypto.randomBytes(18).toString("base64url")}`;
  const legacyGw = randTok("lgw");
  const legacySec = randTok("lsec");
  const legacyEmptyGw = randTok("legw");
  const legacyCliSec = randTok("lcs");
  const legacyCode = randTok("lcode");
  const legacyOpaqueAt = randTok("lat");
  const legacyRt = randTok("lrt");
  const now = Date.now();
  const v3Verifier = crypto.randomBytes(32).toString("base64url");
  const v3Challenge = crypto.createHash("sha256").update(v3Verifier).digest("base64url");

  v3Sql.exec(`
    CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
    CREATE TABLE devices (
      device_id TEXT PRIMARY KEY, name TEXT NOT NULL, gateway_token TEXT NOT NULL,
      device_secret TEXT NOT NULL DEFAULT '', token_epoch INTEGER NOT NULL DEFAULT 0,
      created_at INTEGER NOT NULL, last_seen INTEGER NOT NULL
    );
    CREATE TABLE oauth_clients (
      client_id TEXT PRIMARY KEY, client_name TEXT, client_secret TEXT NOT NULL DEFAULT '',
      token_endpoint_auth_method TEXT NOT NULL DEFAULT 'none', redirect_uris TEXT NOT NULL,
      created_at INTEGER NOT NULL
    );
    CREATE TABLE oauth_codes (
      code TEXT PRIMARY KEY, client_id TEXT NOT NULL, device_id TEXT NOT NULL,
      redirect_uri TEXT NOT NULL, code_challenge TEXT NOT NULL,
      code_challenge_method TEXT NOT NULL, scope TEXT, expires_at INTEGER NOT NULL
    );
    CREATE TABLE oauth_tokens (
      token TEXT PRIMARY KEY, client_id TEXT NOT NULL, device_id TEXT NOT NULL,
      scope TEXT, expires_at INTEGER NOT NULL
    );
    CREATE TABLE oauth_refresh_tokens (
      refresh_token TEXT PRIMARY KEY, client_id TEXT NOT NULL, device_id TEXT NOT NULL,
      scope TEXT, expires_at INTEGER NOT NULL
    );
    CREATE TABLE rate_limits (bucket TEXT PRIMARY KEY, count INTEGER NOT NULL, reset_at INTEGER NOT NULL);
    CREATE TABLE oauth_pairing_codes (
      code_hash TEXT PRIMARY KEY, device_id TEXT NOT NULL, expires_at INTEGER NOT NULL, created_at INTEGER NOT NULL
    );
  `);
  v3Sql.exec("INSERT INTO settings (key, value) VALUES ('_schema_ver', '3')");
  v3Sql.exec(
    "INSERT INTO devices (device_id, name, gateway_token, device_secret, token_epoch, created_at, last_seen) VALUES (?, ?, ?, ?, ?, ?, ?)",
    "dev_v3_full",
    "Legacy Full",
    legacyGw,
    legacySec,
    1000,
    1000,
    now
  );
  v3Sql.exec(
    "INSERT INTO devices (device_id, name, gateway_token, device_secret, token_epoch, created_at, last_seen) VALUES (?, ?, ?, ?, ?, ?, ?)",
    "dev_v3_nosec",
    "Legacy NoSecret",
    legacyEmptyGw,
    "",
    1000,
    1000,
    now
  );
  v3Sql.exec(
    "INSERT INTO oauth_clients (client_id, client_name, client_secret, token_endpoint_auth_method, redirect_uris, created_at) VALUES (?, ?, ?, ?, ?, ?)",
    "dcr_v3_conf",
    "Legacy Conf",
    legacyCliSec,
    "client_secret_post",
    JSON.stringify(["https://example.com/v3"]),
    now
  );
  v3Sql.exec(
    "INSERT INTO oauth_codes (code, client_id, device_id, redirect_uri, code_challenge, code_challenge_method, scope, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    legacyCode,
    "dcr_v3_conf",
    "dev_v3_full",
    "https://example.com/v3",
    v3Challenge,
    "S256",
    "mcp:tools",
    now + 300_000
  );
  v3Sql.exec(
    "INSERT INTO oauth_tokens (token, client_id, device_id, scope, expires_at) VALUES (?, ?, ?, ?, ?)",
    legacyOpaqueAt,
    "dcr_v3_conf",
    "dev_v3_full",
    "mcp:tools",
    now + 300_000
  );
  v3Sql.exec(
    "INSERT INTO oauth_refresh_tokens (refresh_token, client_id, device_id, scope, expires_at) VALUES (?, ?, ?, ?, ?)",
    legacyRt,
    "dcr_v3_conf",
    "dev_v3_full",
    "mcp:tools",
    now + 300_000
  );

  const env = {
    ADMIN_PASSWORD: randTok("adm"),
    CLIENT_TOKEN: randTok("cli"),
    SESSION_SECRET: randTok("ses") + randTok("ses2"),
  };
  let bcwRan = false;
  const v3Hub = new RegistryHub(
    {
      storage: { sql: v3Sql },
      blockConcurrencyWhile(fn) {
        bcwRan = true;
        return Promise.resolve().then(fn);
      },
    },
    env
  );
  assert.equal(bcwRan, true, "Constructor must invoke blockConcurrencyWhile for migration");

  const v3Post = async (p, body) => {
    const r = await v3Hub.fetch(
      new Request(`https://do${p}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      })
    );
    return { status: r.status, data: await r.json() };
  };

  try {
    const authMeta = await v3Hub.getDeviceAuthMeta("dev_v3_full");
    assert.equal(authMeta.exists, true);
    assert.equal(authMeta.gatewayTokenHash, await sha256Base64Url(legacyGw), "getDeviceAuthMeta must return raw base64url hash");
    assert.equal(authMeta.deviceSecretHash, await sha256Base64Url(legacySec));
    assert.ok(!authMeta.gatewayTokenHash.startsWith("sha256:"));

    // Assert zero plaintext remains in SQLite and _schema_ver bumped to 4
    assert.equal(v3Db.prepare("SELECT value FROM settings WHERE key = '_schema_ver'").get().value, "4");
    const migratedFull = v3Db.prepare("SELECT gateway_token, device_secret FROM devices WHERE device_id = ?").get("dev_v3_full");
    const migratedNoSec = v3Db.prepare("SELECT gateway_token, device_secret FROM devices WHERE device_id = ?").get("dev_v3_nosec");
    const migratedCli = v3Db.prepare("SELECT client_secret FROM oauth_clients WHERE client_id = ?").get("dcr_v3_conf");
    const migratedCode = v3Db.prepare("SELECT code FROM oauth_codes").get();
    const migratedAt = v3Db.prepare("SELECT token FROM oauth_tokens").get();
    const migratedRt = v3Db.prepare("SELECT refresh_token FROM oauth_refresh_tokens").get();
    assert.ok(migratedFull.gateway_token.startsWith("sha256:") && !migratedFull.gateway_token.includes(legacyGw));
    assert.ok(migratedFull.device_secret.startsWith("sha256:") && !migratedFull.device_secret.includes(legacySec));
    assert.ok(migratedNoSec.gateway_token.startsWith("sha256:") && migratedNoSec.device_secret === "");
    assert.ok(migratedCli.client_secret.startsWith("sha256:") && !migratedCli.client_secret.includes(legacyCliSec));
    assert.ok(migratedCode.code.startsWith("sha256:") && migratedCode.code !== legacyCode);
    assert.ok(migratedAt.token.startsWith("sha256:") && migratedAt.token !== legacyOpaqueAt);
    assert.ok(migratedRt.refresh_token.startsWith("sha256:") && migratedRt.refresh_token !== legacyRt);

    // RelayHub Bearer verification works seamlessly with raw hash from getDeviceAuthMeta
    const relayCheck = await createTestRelayHub({ deviceId: "dev_v3_full", mode: null });
    try {
      await relayCheck.hub.syncAuthMeta({
        deviceId: "dev_v3_full",
        tokenEpoch: authMeta.tokenEpoch,
        gatewayTokenHash: authMeta.gatewayTokenHash,
        deviceSecretHash: authMeta.deviceSecretHash,
        deleted: false,
      });
      const mcpOk = await relayCheck.hub.verifyMcpRequest(
        "dev_v3_full",
        { type: "gateway_token_or_legacy", token: legacyGw },
        "127.0.0.1"
      );
      assert.equal(mcpOk.valid, true);
      assert.equal(mcpOk.via, "gateway_token");
      const mcpPassHash = await relayCheck.hub.verifyMcpRequest(
        "dev_v3_full",
        { type: "gateway_token_or_legacy", token: migratedFull.gateway_token },
        "127.0.0.1"
      );
      assert.equal(mcpPassHash.valid, false);
    } finally {
      relayCheck.cleanup();
    }

    // verifyGatewayToken & verify-client & pass-the-hash rejection
    assert.equal((await v3Hub.verifyGatewayToken("dev_v3_full", legacyGw)).valid, true);
    assert.equal((await v3Hub.verifyGatewayToken("dev_v3_full", migratedFull.gateway_token)).valid, false);
    assert.equal((await v3Hub.verifyGatewayToken("dev_v3_full", "wrong")).valid, false);
    assert.equal((await v3Hub.verifyOpaqueToken(legacyGw, "dev_v3_full")).valid, true);
    assert.equal((await v3Hub.verifyOpaqueToken(legacyOpaqueAt, "dev_v3_full")).valid, true);
    assert.equal((await v3Hub.verifyOpaqueToken(migratedAt.token, "dev_v3_full")).valid, false, "Pass-the-hash on oauth_tokens must fail");

    // Pass-the-hash on oauth_refresh_tokens must fail; migrated legacy refresh_token still rotates cleanly
    const passHashRt = await v3Post("/oauth/exchange", {
      grant_type: "refresh_token",
      refresh_token: migratedRt.refresh_token,
      client_id: "dcr_v3_conf",
      client_secret: legacyCliSec,
    });
    assert.equal(passHashRt.status, 400, "Pass-the-hash on oauth_refresh_tokens must fail");
    const legacyRtOk = await v3Post("/oauth/exchange", {
      grant_type: "refresh_token",
      refresh_token: legacyRt,
      client_id: "dcr_v3_conf",
      client_secret: legacyCliSec,
    });
    assert.equal(legacyRtOk.status, 200, "Migrated legacy refresh_token must still exchange");

    const verOk = await v3Post("/devices/verify-client", { deviceId: "dev_v3_full", deviceSecret: legacySec });
    assert.equal(verOk.status, 200);
    assert.equal(verOk.data.gatewayToken, undefined, "verify-client must omit plaintext gatewayToken");
    assert.equal(verOk.data.gatewayTokenHash, authMeta.gatewayTokenHash);

    // Worker POST /oauth/authorize works with legacyGw (via verifyGatewayToken) & rejects bad secret
    const regStub = new Proxy(v3Hub, {
      get(target, prop) {
        if (prop === "fetch") return (req, init) => target.fetch(req instanceof Request ? req : new Request(req, init));
        const val = target[prop];
        return typeof val === "function" ? val.bind(target) : val;
      },
    });
    const syncCalls = [];
    const workerEnv = {
      ...env,
      REGISTRY_HUB: { idFromName: () => "global", get: () => regStub },
      RELAY_HUB: {
        idFromName: (id) => id,
        get: () => ({
          fetch: async () => new Response("ok"),
          kickUi: async () => {},
          syncAuthMeta: async (m) => syncCalls.push(m),
          getStateSnapshot: async () => ({ mode: "readonly" }),
          getStateMeta: async () => ({ mode: "readonly" }),
        }),
      },
    };
    const oauthAuthOk = await worker.fetch(
      new Request("https://hub.example.com/oauth/authorize", {
        method: "POST",
        headers: { Origin: "https://hub.example.com", "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          decision: "approve",
          client_id: "dcr_v3_conf",
          device_id: "dev_v3_full",
          redirect_uri: "https://example.com/v3",
          code_challenge: v3Challenge,
          code_challenge_method: "S256",
          secret: legacyGw,
        }),
      }),
      workerEnv
    );
    assert.equal(oauthAuthOk.status, 302);
    const issuedCode = new URL(oauthAuthOk.headers.get("location")).searchParams.get("code");
    assert.ok(issuedCode);
    const storedIssuedCode = v3Db.prepare("SELECT code FROM oauth_codes WHERE code = ?").get(await v3Hub._hashToken(issuedCode));
    assert.ok(storedIssuedCode, "POST /oauth/code must store sha256 hash");

    // Pass-the-hash on authorization_code must fail without consuming legacy hashed row
    const passHashCode = await v3Post("/oauth/exchange", {
      grant_type: "authorization_code",
      code: migratedCode.code,
      client_id: "dcr_v3_conf",
      client_secret: legacyCliSec,
      redirect_uri: "https://example.com/v3",
      code_verifier: v3Verifier,
    });
    assert.equal(passHashCode.status, 400);

    // Migrated legacy authorization_code + legacy client_secret exchange succeeds
    const exLegacy = await v3Post("/oauth/exchange", {
      grant_type: "authorization_code",
      code: legacyCode,
      client_id: "dcr_v3_conf",
      client_secret: legacyCliSec,
      redirect_uri: "https://example.com/v3",
      code_verifier: v3Verifier,
    });
    assert.equal(exLegacy.status, 200);
    assert.ok(exLegacy.data.refresh_token);

    // Refresh with legacy client_secret succeeds; wrong fails 401
    const refBad = await v3Post("/oauth/exchange", {
      grant_type: "refresh_token",
      refresh_token: exLegacy.data.refresh_token,
      client_id: "dcr_v3_conf",
      client_secret: "wrong",
    });
    assert.equal(refBad.status, 401);
    const refOk = await v3Post("/oauth/exchange", {
      grant_type: "refresh_token",
      refresh_token: exLegacy.data.refresh_token,
      client_id: "dcr_v3_conf",
      client_secret: legacyCliSec,
    });
    assert.equal(refOk.status, 200);

    // client_credentials with legacyGw succeeds
    const ccLegacy = await v3Post("/oauth/exchange", {
      grant_type: "client_credentials",
      client_id: "dev_v3_full",
      client_secret: legacyGw,
    });
    assert.equal(ccLegacy.status, 200);

    // Legacy device with empty device_secret issues new secret once on re-register, then omits on next re-register
    const reNoSec = await v3Post("/devices/register", { deviceId: "dev_v3_nosec", name: "Legacy NoSecret" });
    assert.equal(reNoSec.status, 200);
    assert.equal(reNoSec.data.gatewayToken, undefined);
    assert.equal(reNoSec.data.hasGatewayToken, true);
    assert.ok(reNoSec.data.deviceSecret, "Legacy empty device_secret must issue a new secret once");
    const noSecRow = v3Db.prepare("SELECT device_secret FROM devices WHERE device_id = ?").get("dev_v3_nosec");
    assert.ok(noSecRow.device_secret.startsWith("sha256:") && !noSecRow.device_secret.includes(reNoSec.data.deviceSecret));

    const reAgain = await v3Post("/devices/register", {
      deviceId: "dev_v3_nosec",
      deviceSecret: reNoSec.data.deviceSecret,
      name: "Legacy NoSecret",
    });
    assert.equal(reAgain.status, 200);
    assert.equal(reAgain.data.gatewayToken, undefined);
    assert.equal(reAgain.data.deviceSecret, undefined);
    assert.equal(reAgain.data.hasGatewayToken, true);

    // GET /devices/:id & GET /api/admin/devices/:id never expose plaintext credentials
    const { pwVersion } = await v3Hub.getAdminPwVersion();
    const adminCookie = await createSessionCookie({ role: "admin", pwVersion, exp: now + 3600_000 }, env.SESSION_SECRET);
    const regGet = await (await v3Hub.fetch(new Request("https://do/devices/dev_v3_full"))).json();
    assert.equal(regGet.device.gateway_token, undefined);
    assert.equal(regGet.device.device_secret, undefined);
    assert.equal(regGet.device.has_gateway_token, true);

    const adminGet = await (
      await worker.fetch(
        new Request("https://hub.example.com/api/admin/devices/dev_v3_full", {
          headers: { Cookie: `gemini_mcp_session=${encodeURIComponent(adminCookie)}` },
        }),
        workerEnv
      )
    ).json();
    assert.equal(adminGet.device.gateway_token, undefined);
    assert.equal(adminGet.device.device_secret, undefined);
    assert.equal(adminGet.device.has_gateway_token, true);

    // Fresh registration stores only hashes; rotate-token returns new token once & invalidates old
    const freshReg = await v3Post("/devices/register", { name: "FreshHashed" });
    assert.equal(freshReg.status, 200);
    assert.ok(freshReg.data.gatewayToken && freshReg.data.deviceSecret);
    const freshRow = v3Db.prepare("SELECT gateway_token, device_secret FROM devices WHERE device_id = ?").get(freshReg.data.deviceId);
    assert.ok(freshRow.gateway_token.startsWith("sha256:") && !freshRow.gateway_token.includes(freshReg.data.gatewayToken));
    assert.ok(freshRow.device_secret.startsWith("sha256:") && !freshRow.device_secret.includes(freshReg.data.deviceSecret));

    const freshDcr = await v3Post("/oauth/register", {
      client_name: "Fresh Conf",
      redirect_uris: ["https://example.com/fc"],
      token_endpoint_auth_method: "client_secret_post",
    });
    assert.equal(freshDcr.status, 201);
    assert.ok(freshDcr.data.client_secret);
    const freshCliRow = v3Db.prepare("SELECT client_secret FROM oauth_clients WHERE client_id = ?").get(freshDcr.data.client_id);
    assert.ok(freshCliRow.client_secret.startsWith("sha256:") && !freshCliRow.client_secret.includes(freshDcr.data.client_secret));

    const rotRes = await (
      await v3Hub.fetch(new Request(`https://do/devices/${freshReg.data.deviceId}/rotate-token`, { method: "POST" }))
    ).json();
    assert.ok(rotRes.gatewayToken && rotRes.gatewayToken !== freshReg.data.gatewayToken);
    assert.equal((await v3Hub.verifyGatewayToken(freshReg.data.deviceId, freshReg.data.gatewayToken)).valid, false);
    assert.equal((await v3Hub.verifyGatewayToken(freshReg.data.deviceId, rotRes.gatewayToken)).valid, true);
    assert.equal((await v3Hub.verifyOpaqueToken(freshReg.data.gatewayToken, freshReg.data.deviceId)).valid, false);
    assert.equal((await v3Hub.verifyOpaqueToken(rotRes.gatewayToken, freshReg.data.deviceId)).valid, true);

    // Worker /api/client/register re-register omits plaintext tokens cleanly
    const apiReReg = await (
      await worker.fetch(
        new Request("https://hub.example.com/api/client/register", {
          method: "POST",
          headers: { "Content-Type": "application/json", "X-Client-Token": env.CLIENT_TOKEN },
          body: JSON.stringify({ deviceId: freshReg.data.deviceId, deviceSecret: freshReg.data.deviceSecret, name: "FreshHashed" }),
        }),
        workerEnv
      )
    ).json();
    assert.equal(apiReReg.gatewayToken, undefined);
    assert.equal(apiReReg.deviceSecret, undefined);
    assert.equal(apiReReg.hasGatewayToken, true);
    assert.equal(syncCalls.at(-1)?.gatewayToken, undefined);
  } finally {
    try {
      v3Db.close();
    } catch {}
  }

  // --- C. Console UI mock-DOM test: hashed gateway token & default readonly fallback ---
  const rotatedMockTok = randTok("rot");
  const copied = [];
  const devList = [
    { device_id: "dev_hash_1", name: "Hashed 1", has_gateway_token: true },
    { device_id: "dev_hash_2", name: "Hashed 2", has_gateway_token: true },
  ];
  let uiWs = null;
  const uiHarness = await createConsoleHarness({
    WebSocketImpl: class extends FakeConsoleWs {
      constructor(url) {
        super(url);
        uiWs = this;
      }
    },
    fetchImpl: async (rawUrl, opts = {}) => {
      const u = String(rawUrl);
      if (u === "/api/admin/devices") return makeJsonRes({ devices: devList });
      if (u === "/api/admin/devices/dev_hash_1/rotate-token" && opts.method === "POST") {
        return makeJsonRes({ deviceId: "dev_hash_1", gatewayToken: rotatedMockTok });
      }
      if (u.startsWith("/api/admin/devices/dev_hash_1")) {
        // Deliberately omit state.mode to verify fail-closed readonly UI fallback
        return makeJsonRes({
          device: devList[0],
          state: { online: true, workspaces: [], approvals: [], commands: [], diffs: [] },
        });
      }
      if (u.startsWith("/api/admin/devices/dev_hash_2")) {
        return makeJsonRes({
          device: devList[1],
          state: { mode: "bogus_unknown", online: true, workspaces: [], approvals: [], commands: [], diffs: [] },
        });
      }
      return makeJsonRes({ ok: true });
    },
  });
  uiHarness.win.navigator = undefined;
  const origNavDesc = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  Object.defineProperty(globalThis, "navigator", {
    configurable: true,
    writable: true,
    value: { clipboard: { writeText: async (v) => copied.push(String(v)) } },
  });
  try {
    const doc = uiHarness.doc;
    await uiHarness.mount("cred-hash-readonly");
    await waitFor(() => doc.getElementById("devId").textContent === "dev_hash_1", 2000);
    await flushMicrotasks();

    // Missing/unknown mode defaults to readonly
    assert.equal(doc.getElementById("modePill").textContent, "readonly");
    assert.equal(doc.getElementById("modeReadonly").checked, true);

    // Hashed gateway token placeholder & disabled reveal/copy controls
    assert.equal(doc.getElementById("gwToken").textContent, "已哈希存储（仅创建/轮换时显示一次）");
    assert.equal(doc.getElementById("toggleGwBtn").disabled, true);
    assert.equal(doc.getElementById("btnCopyGw").disabled, true);

    // Safe no-op when invoked directly while empty
    await doc.getElementById("toggleGwBtn").dispatchEvent({ type: "click" });
    await doc.getElementById("btnCopyGw").dispatchEvent({ type: "click" });
    assert.equal(copied.length, 0, "Empty rawGwToken must never copy");

    // Rotate token enables reveal/copy for the current view
    await doc.getElementById("btnRotateToken").dispatchEvent({ type: "click" });
    await waitFor(() => doc.getElementById("toggleGwBtn").disabled === false, 2000);
    assert.equal(doc.getElementById("btnCopyGw").disabled, false);
    assert.notEqual(doc.getElementById("gwToken").textContent, rotatedMockTok, "Newly rotated token starts masked");

    await doc.getElementById("toggleGwBtn").dispatchEvent({ type: "click" });
    assert.equal(doc.getElementById("gwToken").textContent, rotatedMockTok);
    assert.equal(doc.getElementById("toggleGwBtn").getAttribute("aria-pressed"), "true");
    await doc.getElementById("btnCopyGw").dispatchEvent({ type: "click" });
    await waitFor(() => copied.length === 1, 1000);
    assert.equal(copied[0], rotatedMockTok);

    // Switching device clears temporary rotated token & restores hashed placeholder + unknown mode -> readonly
    const sel = doc.getElementById("deviceSelect");
    sel.value = "dev_hash_2";
    await sel.dispatchEvent({ type: "change" });
    await waitFor(() => doc.getElementById("devId").textContent === "dev_hash_2", 2000);
    await flushMicrotasks();
    assert.equal(doc.getElementById("modePill").textContent, "readonly");
    assert.equal(doc.getElementById("gwToken").textContent, "已哈希存储（仅创建/轮换时显示一次）");
    assert.equal(doc.getElementById("toggleGwBtn").disabled, true);
    assert.equal(doc.getElementById("btnCopyGw").disabled, true);
    assert.equal(doc.getElementById("toggleGwBtn").getAttribute("aria-pressed"), "false");

    // Switching back does not resurrect rotated plaintext token
    sel.value = "dev_hash_1";
    await sel.dispatchEvent({ type: "change" });
    await waitFor(() => doc.getElementById("devId").textContent === "dev_hash_1", 2000);
    await flushMicrotasks();
    assert.equal(doc.getElementById("gwToken").textContent, "已哈希存储（仅创建/轮换时显示一次）");
    assert.equal(doc.getElementById("toggleGwBtn").disabled, true);
    assert.equal(doc.getElementById("btnCopyGw").disabled, true);
  } finally {
    await uiHarness.doc.getElementById("btnLogout")?.dispatchEvent({ type: "click" }).catch(() => {});
    if (uiWs) {
      uiWs.onclose = null;
      uiWs.close();
    }
    if (origNavDesc) Object.defineProperty(globalThis, "navigator", origNavDesc);
    uiHarness.restore();
  }

  // Client re-register preserves existing gatewayToken; Worker /ws/client omits gatewayToken from syncAuthMeta
  const cliSrc = await fs.readFile(path.join(ROOT, "client", "index.mjs"), "utf-8");
  assert.ok(cliSrc.includes("gatewayToken: reg.gatewayToken || prevGatewayToken"));
  const wSrc = await fs.readFile(path.join(ROOT, "worker", "index.mjs"), "utf-8");
  const wsBlock = wSrc.slice(wSrc.indexOf('if (p === "/ws/client"'), wSrc.indexOf("return relay.fetch(request);"));
  assert.ok(!wsBlock.includes("gatewayToken:"));

  console.log("[PASS] Credential hashing v3->v4 migration, show-once API/UI, pass-the-hash guard & ReadOnly default");
}

async function testConsoleB1ToB5Regressions() {
  // B2 CSS & B1 HTML static contracts
  const cssTxt = await fs.readFile(path.join(ROOT, "public", "console.css"), "utf-8");
  const htmlTxt = await fs.readFile(path.join(ROOT, "public", "index.html"), "utf-8");
  assert.ok(htmlTxt.includes('class="topbar hidden"'), "B1: topbar must start hidden to avoid cold-load empty bar");
  assert.ok(cssTxt.includes("body:has(#appMain.hidden) .topbar"), "B1: CSS must hide topbar whenever appMain is hidden");
  for (const sel of ["#termDeck", "#policySection", "#extToolSection", "#deviceOverviewSection", "#automationMetricsSection"]) {
    assert.ok(cssTxt.includes(sel), `B2: missing section selector ${sel}`);
  }
  assert.ok(cssTxt.includes("content-visibility: auto;"), "B2: missing content-visibility: auto");
  assert.ok(cssTxt.includes("contain-intrinsic-block-size: auto"), "B2: missing contain-intrinsic-block-size: auto");
  assert.ok(
    cssTxt.includes("@supports not ((content-visibility: auto) and (contain-intrinsic-block-size: auto 1px))"),
    "B2: missing @supports not fallback"
  );

  const makeDeferred = () => {
    let resolve;
    let reject;
    const promise = new Promise((res, rej) => {
      resolve = res;
      reject = rej;
    });
    return { promise, resolve, reject };
  };
  const readToasts = (doc) =>
    Array.from(doc.getElementById("toastRegion").children).map((el) => ({
      text: el.children[0]?.textContent || el.textContent || "",
      isError: el.classList.contains("is-error"),
    }));
  const clearToasts = (doc) => doc.getElementById("toastRegion").replaceChildren();
  const sampleState = (name = "B1 Ready Device") => ({
    deviceName: name,
    online: true,
    mode: "auto",
    ocrMode: "off",
    workspaces: [{ path: "D:/ws", enabled: true }],
    approvals: [],
    commands: [],
    diffs: [],
    jobs: [],
    externalServersState: [],
    externalToolsState: [],
  });

  // 1) B5 + B1: Unauthenticated cold boot probes /api/auth/session once, skips /api/admin/devices (no 401), keeps topbar/appMain hidden
  {
    const calls = [];
    const h = await createConsoleHarness({
      WebSocketImpl: FakeConsoleWs,
      sessionResponse: null,
      fetchImpl: async (url, opts = {}) => {
        calls.push({ url: String(url), cache: opts.cache });
        if (String(url) === "/api/auth/session") return makeJsonRes({ authenticated: false });
        throw new Error("Unexpected fetch: " + url);
      },
    });
    try {
      await h.mount("b5-unauth-boot");
      assert.deepEqual(calls, [{ url: "/api/auth/session", cache: "no-store" }]);
      assert.equal(h.doc.getElementById("loginCard").classList.contains("hidden"), false);
      assert.equal(h.doc.getElementById("topbar").classList.contains("hidden"), true);
      assert.equal(h.doc.getElementById("appMain").classList.contains("hidden"), true);
      assert.equal(h.doc.getElementById("sectionNav").classList.contains("hidden"), true);
    } finally {
      h.restore();
    }
  }

  // 2) B5 + B1: /api/auth/session 500 error is NOT swallowed and does NOT leave blank screen
  {
    const calls = [];
    const h = await createConsoleHarness({
      WebSocketImpl: FakeConsoleWs,
      sessionResponse: null,
      fetchImpl: async (url) => {
        calls.push(String(url));
        if (String(url) === "/api/auth/session") return makeJsonRes({ error: "Upstream unavailable" }, 503);
        throw new Error("Unexpected fetch: " + url);
      },
    });
    try {
      await h.mount("b5-session-503");
      assert.deepEqual(calls, ["/api/auth/session"]);
      assert.equal(h.doc.getElementById("loginCard").classList.contains("hidden"), false, "Must never leave blank screen on session error");
      assert.match(h.doc.getElementById("loginErr").textContent, /Upstream unavailable/);
      assert.equal(h.doc.getElementById("loginErr").classList.contains("hidden"), false);
      assert.ok(readToasts(h.doc).some((t) => t.isError && t.text.includes("Upstream unavailable")));
    } finally {
      h.restore();
    }
  }

  // 3) B1: Authenticated cold boot keeps topbar & appMain hidden until loadDevice resolves, then reveals atomically
  {
    const devDeferred = makeDeferred();
    let wsRef = null;
    const h = await createConsoleHarness({
      WebSocketImpl: class extends FakeConsoleWs {
        constructor(url) {
          super(url);
          wsRef = this;
        }
      },
      fetchImpl: async (url) => {
        const u = String(url);
        if (u === "/api/admin/devices") return makeJsonRes({ devices: [{ device_id: "dev_b1", name: "B1 Ready Device" }] });
        if (u.startsWith("/api/admin/devices/dev_b1?meta=1")) return await devDeferred.promise;
        return makeJsonRes({ ok: true });
      },
    });
    try {
      await h.mount("b1-deferred-reveal");
      // While loadDevice is pending: deviceSelect is populated & mutation controls disabled, but appMain/topbar remain hidden (zero layout jump)
      assert.equal(h.doc.getElementById("deviceSelect").value, "dev_b1");
      assert.equal(h.doc.getElementById("btnRotateToken").disabled, true);
      assert.equal(h.doc.getElementById("appMain").classList.contains("hidden"), true);
      assert.equal(h.doc.getElementById("topbar").classList.contains("hidden"), true);

      devDeferred.resolve(
        makeJsonRes({ device: { device_id: "dev_b1", name: "B1 Ready Device" }, meta: sampleState("B1 Ready Device") })
      );
      await waitFor(() => !h.doc.getElementById("appMain").classList.contains("hidden"), 2000);
      assert.equal(h.doc.getElementById("topbar").classList.contains("hidden"), false);
      assert.equal(h.doc.getElementById("topActions").classList.contains("hidden"), false);
      assert.equal(h.doc.getElementById("sectionNav").classList.contains("hidden"), false);
      assert.equal(h.doc.getElementById("deviceContent").classList.contains("hidden"), false);
      assert.equal(h.doc.getElementById("devTitle").textContent, "B1 Ready Device");
      assert.equal(h.doc.getElementById("btnRotateToken").disabled, false);
    } finally {
      await h.doc.getElementById("btnLogout")?.dispatchEvent({ type: "click" }).catch(() => {});
      if (wsRef) {
        wsRef.onclose = null;
        wsRef.close();
      }
      h.restore();
    }
  }

  // 4) B1: Cold boot failures (devices list 500 & device detail 500) never leave blank screen; empty devices shows emptyDeviceCard
  {
    const hListErr = await createConsoleHarness({
      WebSocketImpl: FakeConsoleWs,
      fetchImpl: async (url) => {
        if (String(url) === "/api/admin/devices") return makeJsonRes({ error: "Registry down" }, 500);
        return makeJsonRes({ ok: true });
      },
    });
    try {
      await hListErr.mount("b1-list-500");
      assert.equal(hListErr.doc.getElementById("appMain").classList.contains("hidden"), false, "Must show error shell instead of blank screen");
      assert.equal(hListErr.doc.getElementById("topbar").classList.contains("hidden"), false);
      assert.equal(hListErr.doc.getElementById("devTitle").textContent, "加载失败");
      assert.match(hListErr.doc.getElementById("hostMeta").textContent, /Registry down/);
    } finally {
      hListErr.restore();
    }

    const hDevErr = await createConsoleHarness({
      WebSocketImpl: FakeConsoleWs,
      fetchImpl: async (url) => {
        if (String(url) === "/api/admin/devices") return makeJsonRes({ devices: [{ device_id: "dev_err", name: "Broken" }] });
        if (String(url).startsWith("/api/admin/devices/dev_err?meta=1")) return makeJsonRes({ error: "Relay timeout" }, 502);
        return makeJsonRes({ ok: true });
      },
    });
    try {
      await hDevErr.mount("b1-dev-502");
      assert.equal(hDevErr.doc.getElementById("appMain").classList.contains("hidden"), false);
      assert.equal(hDevErr.doc.getElementById("topbar").classList.contains("hidden"), false);
      assert.equal(hDevErr.doc.getElementById("devTitle").textContent, "加载失败");
      assert.match(hDevErr.doc.getElementById("hostMeta").textContent, /Relay timeout/);
    } finally {
      hDevErr.restore();
    }

    const hEmpty = await createConsoleHarness({
      WebSocketImpl: FakeConsoleWs,
      fetchImpl: async (url) => {
        if (String(url) === "/api/admin/devices") return makeJsonRes({ devices: [] });
        return makeJsonRes({ ok: true });
      },
    });
    try {
      await hEmpty.mount("b1-empty-devices");
      assert.equal(hEmpty.doc.getElementById("appMain").classList.contains("hidden"), false);
      assert.equal(hEmpty.doc.getElementById("topbar").classList.contains("hidden"), false);
      assert.equal(hEmpty.doc.getElementById("emptyDeviceCard").classList.contains("hidden"), false);
      assert.equal(hEmpty.doc.getElementById("deviceContent").classList.contains("hidden"), true);
      assert.equal(hEmpty.doc.getElementById("sectionNav").classList.contains("hidden"), true);
    } finally {
      hEmpty.restore();
    }
  }

  // 5) B3: ResizeObserver caches scrollPaddingTop; scroll frames do NOT call getComputedStyle; resize refreshes threshold
  {
    let roCallback = null;
    const observed = [];
    let scrollPaddingPx = "100px";
    let gcsRootCalls = 0;
    let scrollHandler = null;
    const origRO = Object.getOwnPropertyDescriptor(globalThis, "ResizeObserver");
    const origGCS = Object.getOwnPropertyDescriptor(globalThis, "getComputedStyle");
    const h = await createConsoleHarness({
      WebSocketImpl: FakeConsoleWs,
      fetchImpl: async (url) => {
        if (String(url) === "/api/admin/devices") return makeJsonRes({ devices: [] });
        return makeJsonRes({ ok: true });
      },
    });
    try {
      const nav = h.doc.getElementById("sectionNav");
      const a1 = h.doc.createElement("a");
      a1.setAttribute("href", "#approvalSection");
      a1.setAttribute("aria-current", "location");
      a1.hash = "#approvalSection";
      const a2 = h.doc.createElement("a");
      a2.setAttribute("href", "#termDeck");
      a2.hash = "#termDeck";
      nav.appendChild(a1);
      nav.appendChild(a2);
      Object.defineProperty(nav, "offsetWidth", { value: 400, configurable: true });
      Object.defineProperty(h.doc.getElementById("topbar"), "offsetHeight", { value: 72, configurable: true });
      h.doc.documentElement.clientHeight = 800;
      h.doc.documentElement.scrollHeight = 3000;
      h.win.scrollY = 0;
      h.win.addEventListener = (type, fn) => {
        if (type === "scroll") scrollHandler = fn;
      };
      let termTop = 140;
      h.doc.getElementById("approvalSection").getBoundingClientRect = () => ({ left: 0, top: 20, width: 300, height: 200 });
      h.doc.getElementById("termDeck").getBoundingClientRect = () => ({ left: 0, top: termTop, width: 300, height: 400 });

      globalThis.ResizeObserver = class {
        constructor(cb) {
          roCallback = cb;
        }
        observe(el) {
          observed.push(el);
        }
      };
      globalThis.getComputedStyle = (el) => {
        if (el === h.doc.documentElement) gcsRootCalls++;
        return { display: "block", scrollPaddingTop: scrollPaddingPx };
      };

      await h.mount("b3-nav-ro");
      assert.ok(roCallback, "B3: ResizeObserver must be created");
      assert.ok(observed.includes(h.doc.getElementById("topbar")), "B3: ResizeObserver must observe topbar");
      assert.ok(observed.includes(h.doc.documentElement), "B3: ResizeObserver must observe documentElement");
      assert.ok(scrollHandler, "B3: scroll listener must be registered");

      const callsAfterInit = gcsRootCalls;
      // Scroll #1: termTop=140 > edge(102) -> stays on approvalSection, ZERO getComputedStyle calls
      scrollHandler();
      await new Promise((r) => setTimeout(r, 20));
      assert.equal(a1.getAttribute("aria-current"), "location");
      assert.equal(a2.getAttribute("aria-current"), null);

      // Scroll #2: termTop=90 <= edge(102) -> switches to termDeck, still ZERO getComputedStyle calls
      termTop = 90;
      scrollHandler();
      await new Promise((r) => setTimeout(r, 20));
      assert.equal(a2.getAttribute("aria-current"), "location");
      assert.equal(gcsRootCalls, callsAfterInit, "B3: trackSection scroll frames must NOT call getComputedStyle");

      // Responsive breakpoint changes scrollPaddingTop to 160px -> ResizeObserver refreshes cached edge
      termTop = 150;
      scrollPaddingPx = "160px";
      roCallback();
      await new Promise((r) => setTimeout(r, 20));
      assert.ok(gcsRootCalls > callsAfterInit, "B3: ResizeObserver must refresh cached scrollPaddingTop");
      assert.equal(a2.getAttribute("aria-current"), "location", "B3: refreshed edge 162px must keep termDeck active at top=150");
      const callsAfterResize = gcsRootCalls;
      scrollHandler();
      await new Promise((r) => setTimeout(r, 20));
      assert.equal(gcsRootCalls, callsAfterResize, "B3: subsequent scroll after resize still must NOT call getComputedStyle");
    } finally {
      if (!origRO) delete globalThis.ResizeObserver;
      else Object.defineProperty(globalThis, "ResizeObserver", origRO);
      if (!origGCS) delete globalThis.getComputedStyle;
      else Object.defineProperty(globalThis, "getComputedStyle", origGCS);
      h.restore();
    }
  }

  // 6) B4: Login dedupe, disabled state, network & non-JSON handling, finally restore, and refreshAll honest toast
  {
    let sessionProbeCount = 0;
    let loginCalls = 0;
    let nextLoginHandler = null;
    let nextDevicesHandler = null;
    let nextDeviceDetailHandler = null;
    let wsRef = null;
    const h = await createConsoleHarness({
      WebSocketImpl: class extends FakeConsoleWs {
        constructor(url) {
          super(url);
          wsRef = this;
        }
      },
      sessionResponse: null,
      fetchImpl: async (url, opts = {}) => {
        const u = String(url);
        if (u === "/api/auth/session") {
          sessionProbeCount++;
          return makeJsonRes({ authenticated: false });
        }
        if (u === "/login" && opts.method === "POST") {
          loginCalls++;
          return await nextLoginHandler();
        }
        if (u === "/api/admin/devices") {
          return await nextDevicesHandler();
        }
        if (u.startsWith("/api/admin/devices/dev_b4?meta=1")) {
          return await nextDeviceDetailHandler();
        }
        return makeJsonRes({ ok: true });
      },
    });
    try {
      await h.mount("b4-login-and-refresh");
      assert.equal(sessionProbeCount, 1);
      const form = h.doc.getElementById("loginForm");
      const pw = h.doc.getElementById("loginPw");
      const toggle = h.doc.getElementById("toggleLoginPw");
      const submitBtn = h.doc.getElementById("btnLoginSubmit");
      const errBox = h.doc.getElementById("loginErr");

      // Duplicate submit prevention + disabled controls + network error + finally restore
      const loginDef = makeDeferred();
      nextLoginHandler = () => loginDef.promise;
      pw.value = "pw1";
      const p1 = form.dispatchEvent({ type: "submit" });
      assert.equal(submitBtn.disabled, true);
      assert.equal(pw.disabled, true);
      assert.equal(toggle.disabled, true);
      const p2 = form.dispatchEvent({ type: "submit" });
      await p2;
      assert.equal(loginCalls, 1, "B4: duplicate login submit must be ignored while in flight");
      loginDef.reject(new TypeError("network down"));
      await p1;
      assert.equal(submitBtn.disabled, false);
      assert.equal(pw.disabled, false);
      assert.equal(toggle.disabled, false);
      assert.equal(submitBtn.textContent, "登录控制台");
      assert.match(errBox.textContent, /network down/);
      assert.equal(errBox.classList.contains("hidden"), false);

      // HTTP 502 HTML non-JSON error
      nextLoginHandler = async () => ({
        ok: false,
        status: 502,
        headers: { get: () => "text/html" },
        text: async () => "<html><body>502 Bad Gateway</body></html>",
      });
      await form.dispatchEvent({ type: "submit" });
      assert.equal(submitBtn.disabled, false);
      assert.match(errBox.textContent, /502/);
      assert.doesNotMatch(errBox.textContent, /SyntaxError|<html>/i);

      // HTTP 200 non-JSON response
      nextLoginHandler = async () => ({
        ok: true,
        status: 200,
        headers: { get: () => "text/plain" },
        text: async () => "plain ok",
      });
      await form.dispatchEvent({ type: "submit" });
      assert.equal(submitBtn.disabled, false);
      assert.match(errBox.textContent, /非 JSON/);

      // HTTP 401 JSON error
      nextLoginHandler = async () => makeJsonRes({ error: "密码错误" }, 401);
      await form.dispatchEvent({ type: "submit" });
      assert.equal(submitBtn.disabled, false);
      assert.equal(errBox.textContent, "密码错误");

      // Successful login -> initApp (no second /api/auth/session probe!) -> loadDevice -> appMain revealed
      nextLoginHandler = async () => makeJsonRes({ ok: true }, 200);
      nextDevicesHandler = async () => makeJsonRes({ devices: [{ device_id: "dev_b4", name: "B4 Dev" }] });
      nextDeviceDetailHandler = async () =>
        makeJsonRes({ device: { device_id: "dev_b4", name: "B4 Dev" }, meta: sampleState("B4 Dev") });
      await form.dispatchEvent({ type: "submit" });
      assert.equal(sessionProbeCount, 1, "B5: post-login initApp must NOT re-probe /api/auth/session");
      assert.equal(submitBtn.disabled, false);
      assert.equal(pw.value, "");
      assert.equal(h.doc.getElementById("appMain").classList.contains("hidden"), false);
      assert.equal(h.doc.getElementById("loginCard").classList.contains("hidden"), true);

      // refreshAll: list failure must NOT toast "设备状态已刷新"
      clearToasts(h.doc);
      nextDevicesHandler = async () => makeJsonRes({ error: "List failed" }, 500);
      await h.doc.getElementById("btnRefresh").dispatchEvent({ type: "click" });
      let toasts = readToasts(h.doc);
      assert.ok(toasts.some((t) => t.isError && t.text.includes("List failed")));
      assert.ok(!toasts.some((t) => t.text.includes("设备状态已刷新")), "B4: list failure must not toast refreshed");

      // refreshAll: device detail failure must NOT toast "设备状态已刷新"
      clearToasts(h.doc);
      nextDevicesHandler = async () => makeJsonRes({ devices: [{ device_id: "dev_b4", name: "B4 Dev" }] });
      nextDeviceDetailHandler = async () => makeJsonRes({ error: "Detail failed" }, 500);
      await h.doc.getElementById("btnRefresh").dispatchEvent({ type: "click" });
      toasts = readToasts(h.doc);
      assert.ok(toasts.some((t) => t.isError && t.text.includes("Detail failed")));
      assert.ok(!toasts.some((t) => t.text.includes("设备状态已刷新")), "B4: detail failure must not toast refreshed");

      // refreshAll: stale superseded request must NOT fire an extra refreshed toast
      clearToasts(h.doc);
      const staleListDef = makeDeferred();
      let listAttempt = 0;
      nextDevicesHandler = () => {
        listAttempt++;
        if (listAttempt === 1) return staleListDef.promise;
        return Promise.resolve(makeJsonRes({ devices: [{ device_id: "dev_b4", name: "B4 Dev" }] }));
      };
      nextDeviceDetailHandler = async () =>
        makeJsonRes({ device: { device_id: "dev_b4", name: "B4 Dev" }, meta: sampleState("B4 Dev") });
      const r1 = h.doc.getElementById("btnRefresh").dispatchEvent({ type: "click" });
      const r2 = h.doc.getElementById("btnRefresh").dispatchEvent({ type: "click" });
      await r2;
      staleListDef.resolve(makeJsonRes({ devices: [{ device_id: "dev_b4", name: "B4 Dev" }] }));
      await r1;
      toasts = readToasts(h.doc);
      assert.equal(
        toasts.filter((t) => !t.isError && t.text.includes("设备状态已刷新")).length,
        1,
        "B4: only the latest successful refresh may toast refreshed"
      );
      assert.equal(sessionProbeCount, 1, "B5: refreshAll must NOT probe /api/auth/session");
    } finally {
      await h.doc.getElementById("btnLogout")?.dispatchEvent({ type: "click" }).catch(() => {});
      if (wsRef) {
        wsRef.onclose = null;
        wsRef.close();
      }
      h.restore();
    }
  }

  console.log("[PASS] B1–B5 console cold-boot CLS, content-visibility, ResizeObserver nav, login/refresh hardening & session probe");
}

async function testConsoleC1ToC3VisualMobileRegressions() {
  const cssTxt = await fs.readFile(path.join(ROOT, "public", "console.css"), "utf-8");
  const htmlTxt = await fs.readFile(path.join(ROOT, "public", "index.html"), "utf-8");

  // C1: Empty approval section collapses section-head spacing & bottom border
  assert.ok(
    cssTxt.includes("#approvalSection:has(> #approvalList:empty):has(> #approvalHistoryWrap.hidden) > .section-head"),
    "C1: CSS must collapse empty approvalSection header spacing/divider"
  );

  // C2: Concise #extSrvApproval option text preserving mandatory/global rule clarity
  const selMatch = htmlTxt.match(/<select[^>]*id="extSrvApproval"[^>]*>([\s\S]*?)<\/select>/i);
  assert.ok(selMatch, "C2: missing #extSrvApproval select");
  const optTexts = [...selMatch[1].matchAll(/<option[^>]*>([^<]+)<\/option>/gi)].map((m) => m[1].trim());
  assert.equal(optTexts.length, 3, "C2: expected 3 approvalPolicy options");
  for (const txt of optTexts) {
    assert.ok(txt.length <= 28, `C2: option text too verbose for 375px mobile: ${txt}`);
  }
  assert.match(optTexts[0], /全局|覆盖|强制/, "C2: auto option must keep global/mandatory rule hint");

  // C3: Mobile host-meta stacking & approval section-head-right alignment rules
  assert.ok(cssTxt.includes(".host-meta-sep { display: none; }"), "C3: mobile CSS must hide host-meta separator when stacked");
  assert.ok(
    cssTxt.includes("#approvalSection .section-head-right { inline-size: 100%; justify-content: space-between;"),
    "C3: mobile CSS must align approvalSection .section-head-right cleanly across width"
  );

  // C2 + C3 runtime DOM check: concise readonly summary, structured hostMeta spans, and recovery after error
  let failDetail = false;
  let wsRef = null;
  class C3Ws extends FakeConsoleWs {
    constructor(url) {
      super(url);
      wsRef = this;
    }
  }
  const h = await createConsoleHarness({
    WebSocketImpl: C3Ws,
    fetchImpl: async (url) => {
      const u = String(url);
      if (u === "/api/admin/devices") return makeJsonRes({ devices: [{ device_id: "dev_c3", name: "Audit Box" }] });
      if (u === "/api/admin/devices/dev_c3?meta=1") {
        if (failDetail) return makeJsonRes({ error: "Temp down" }, 503);
        return makeJsonRes({
          device: { device_id: "dev_c3", name: "Audit Box" },
          state: {
            deviceName: "Audit Box",
            online: true,
            mode: "readonly",
            clientInfo: { host: "Audit Workstation", os: "win32 10.0.22631" },
            workspaces: [{ path: "D:\\demo", enabled: true }],
            approvals: [],
            commands: [],
            diffs: [],
          },
        });
      }
      return makeJsonRes({ ok: true });
    },
  });
  try {
    await h.mount("c1-c3-visual-mobile");
    assert.equal(
      h.doc.getElementById("telemetrySummary").textContent,
      "1 个授权工作区 · 仅只读检查",
      "C2: readonly telemetry summary must avoid redundant wording"
    );
    const hostMeta = h.doc.getElementById("hostMeta");
    const items = hostMeta.children.filter((c) => c.classList.contains("host-meta-item"));
    const seps = hostMeta.children.filter((c) => c.classList.contains("host-meta-sep"));
    assert.equal(items.length, 2, "C3: hostMeta must render 2 structured .host-meta-item spans");
    assert.equal(seps.length, 1, "C3: hostMeta must render 1 .host-meta-sep span");
    assert.equal(items[0].textContent, "主机: Audit Workstation");
    assert.equal(items[1].textContent, "系统: win32 10.0.22631");
    assert.equal(seps[0].getAttribute("aria-hidden"), "true");

    // Simulate transient error then recovery with identical host/os: dataset.hostSig must reset so spans re-render
    failDetail = true;
    await h.doc.getElementById("btnRefresh").dispatchEvent({ type: "click" });
    assert.equal(hostMeta.children.length, 0);
    assert.match(hostMeta.textContent, /Temp down/);
    failDetail = false;
    await h.doc.getElementById("btnRefresh").dispatchEvent({ type: "click" });
    assert.equal(
      hostMeta.children.filter((c) => c.classList.contains("host-meta-item")).length,
      2,
      "C3: hostMeta structured spans must re-render after error recovery"
    );
  } finally {
    await h.doc.getElementById("btnLogout")?.dispatchEvent({ type: "click" }).catch(() => {});
    if (wsRef) {
      wsRef.onclose = null;
      wsRef.close();
    }
    h.restore();
  }

  console.log("[PASS] C1–C3 empty approval collapse, concise copy & mobile hostMeta/header polish");
}

async function main() {
  await testSecM1DomainPolicyAndDnsGuard();
  await testSecM2OAuthDcrAndRefreshHardening();
  await testSecM3AndWorkerLowFixes();
  await testLow05ClientRedactionAndSafeEnv();
  await testConsolePerfAndPolicyDrift();
  await testClientHotPathsProof();
  await testDeadCodeRemoved();
  await testCredentialHashingMigrationAndReadonlyDefault();
  await testConsoleB1ToB5Regressions();
  await testConsoleC1ToC3VisualMobileRegressions();
  console.log("\nALL BATCH 2 HARDENING & PERF REGRESSION TESTS PASSED!");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
