// RegistryHub Durable Object (SQLite-backed):
// Stores devices, per-device gatewayTokens & deviceSecrets, PBKDF2 admin password, rate limits, and OAuth 2.1 PKCE state.

import { DurableObject } from "cloudflare:workers";
import {
  pbkdf2Hash,
  randomToken,
  sha256Base64Url,
  signStatelessAccessToken,
  timingSafeEqualStr,
  verifyPbkdf2,
} from "./crypto.mjs";
import { safeDecodeSeg } from "./http-util.mjs";

const DEVICE_ID_RE = /^[a-zA-Z0-9_-]{4,64}$/;
const ALLOWED_AUTH_METHODS = new Set(["none", "client_secret_post", "client_secret_basic"]);
const GOOGLE_OAUTH_REDIRECT_HOSTS = new Set([
  "oauth-redirect.googleusercontent.com",
  "oauth-redirect-sandbox.googleusercontent.com",
  "oauth-redirect-test.googleusercontent.com",
]);

const PAIRING_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

function randomHex(byteLen = 5) {
  const bytes = new Uint8Array(byteLen);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function isAllowedRedirectUri(uriStr) {
  if (typeof uriStr !== "string" || !uriStr || uriStr.length > 2048) return false;
  let u;
  try {
    u = new URL(uriStr);
  } catch {
    return false;
  }
  if (u.username || u.password || u.hash) return false;
  if (u.protocol === "https:") return Boolean(u.hostname);
  if (u.protocol === "http:") {
    return u.hostname === "localhost" || u.hostname === "127.0.0.1" || u.hostname === "[::1]" || u.hostname === "::1";
  }
  return false;
}

function isGoogleOAuthRedirectUri(uriStr) {
  if (!isAllowedRedirectUri(uriStr)) return false;
  const u = new URL(uriStr);
  if (u.protocol !== "https:") return false;
  if (GOOGLE_OAUTH_REDIRECT_HOSTS.has(u.hostname)) return true;
  return u.hostname === "vertexaisearch.cloud.google.com" && u.pathname.startsWith("/oauth-redirect");
}

class BadJsonError extends Error {}

async function readBodyJson(request) {
  let text;
  try {
    text = await request.text();
  } catch {
    throw new BadJsonError("Unable to read request body");
  }
  if (!text) return {};
  try {
    const parsed = JSON.parse(text);
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : {};
  } catch {
    throw new BadJsonError("Invalid JSON body");
  }
}

export class RegistryHub extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this._cachedPwVer = null;
    this._credsMigrated = false;
    this._migratePromise = null;
    this._initSchema();
    if (typeof ctx.blockConcurrencyWhile === "function") {
      ctx.blockConcurrencyWhile(() => this._ensureCredentialsMigrated());
    }
  }

  _initSchema() {
    try {
      const r = this.sql.exec("SELECT value FROM settings WHERE key = '_schema_ver'").toArray();
      if (r.length && r[0].value === "4") return;
    } catch {}

    this.sql.exec(`
      CREATE TABLE IF NOT EXISTS settings (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS devices (
        device_id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        gateway_token TEXT NOT NULL,
        device_secret TEXT NOT NULL DEFAULT '',
        token_epoch INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL,
        last_seen INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS oauth_clients (
        client_id TEXT PRIMARY KEY,
        client_name TEXT,
        client_secret TEXT NOT NULL DEFAULT '',
        token_endpoint_auth_method TEXT NOT NULL DEFAULT 'none',
        redirect_uris TEXT NOT NULL,
        created_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS oauth_codes (
        code TEXT PRIMARY KEY,
        client_id TEXT NOT NULL,
        device_id TEXT NOT NULL,
        redirect_uri TEXT NOT NULL,
        code_challenge TEXT NOT NULL,
        code_challenge_method TEXT NOT NULL,
        scope TEXT,
        expires_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS oauth_tokens (
        token TEXT PRIMARY KEY,
        client_id TEXT NOT NULL,
        device_id TEXT NOT NULL,
        scope TEXT,
        expires_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS oauth_refresh_tokens (
        refresh_token TEXT PRIMARY KEY,
        client_id TEXT NOT NULL,
        device_id TEXT NOT NULL,
        scope TEXT,
        expires_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS rate_limits (
        bucket TEXT PRIMARY KEY,
        count INTEGER NOT NULL,
        reset_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS oauth_pairing_codes (
        code_hash TEXT PRIMARY KEY,
        device_id TEXT NOT NULL,
        expires_at INTEGER NOT NULL,
        created_at INTEGER NOT NULL
      );
    `);

    const cols = this.sql.exec("PRAGMA table_info(devices)").toArray();
    if (!cols.some((c) => c.name === "device_secret")) {
      this.sql.exec("ALTER TABLE devices ADD COLUMN device_secret TEXT NOT NULL DEFAULT ''");
    }
    if (!cols.some((c) => c.name === "token_epoch")) {
      this.sql.exec("ALTER TABLE devices ADD COLUMN token_epoch INTEGER NOT NULL DEFAULT 0");
    }
    this.sql.exec("UPDATE devices SET token_epoch = CASE WHEN created_at > 1000 THEN created_at ELSE 1000 END WHERE token_epoch <= 0");

    const clientCols = this.sql.exec("PRAGMA table_info(oauth_clients)").toArray();
    if (!clientCols.some((c) => c.name === "client_secret")) {
      this.sql.exec("ALTER TABLE oauth_clients ADD COLUMN client_secret TEXT NOT NULL DEFAULT ''");
    }
    if (!clientCols.some((c) => c.name === "token_endpoint_auth_method")) {
      this.sql.exec("ALTER TABLE oauth_clients ADD COLUMN token_endpoint_auth_method TEXT NOT NULL DEFAULT 'none'");
    }

    this.sql.exec(`
      CREATE INDEX IF NOT EXISTS idx_devices_created_at ON devices (created_at DESC);
      CREATE INDEX IF NOT EXISTS idx_oauth_clients_created_at ON oauth_clients (created_at DESC, client_id);
      CREATE INDEX IF NOT EXISTS idx_oauth_codes_expires_at ON oauth_codes (expires_at);
      CREATE INDEX IF NOT EXISTS idx_oauth_codes_device_id ON oauth_codes (device_id);
      CREATE INDEX IF NOT EXISTS idx_oauth_tokens_device_expires ON oauth_tokens (device_id, expires_at DESC, token);
      CREATE INDEX IF NOT EXISTS idx_oauth_tokens_expires_at ON oauth_tokens (expires_at);
      CREATE INDEX IF NOT EXISTS idx_oauth_refresh_device_expires ON oauth_refresh_tokens (device_id, expires_at DESC, refresh_token);
      CREATE INDEX IF NOT EXISTS idx_oauth_refresh_expires_at ON oauth_refresh_tokens (expires_at);
      CREATE INDEX IF NOT EXISTS idx_rate_limits_reset_at ON rate_limits (reset_at);
      CREATE INDEX IF NOT EXISTS idx_pairing_device_created ON oauth_pairing_codes (device_id, created_at DESC);
      CREATE INDEX IF NOT EXISTS idx_pairing_expires_at ON oauth_pairing_codes (expires_at);
    `);
  }

  async _ensureCredentialsMigrated() {
    if (this._credsMigrated) return;
    if (this._migratePromise) return this._migratePromise;
    this._migratePromise = (async () => {
      if (this._getSetting("_schema_ver") === "4") {
        this._credsMigrated = true;
        return;
      }
      const devRows = this.sql.exec("SELECT device_id, gateway_token, device_secret FROM devices").toArray();
      for (const row of devRows) {
        const nextGw = row.gateway_token && !row.gateway_token.startsWith("sha256:")
          ? await this._hashToken(row.gateway_token)
          : row.gateway_token;
        const nextSec = row.device_secret && !row.device_secret.startsWith("sha256:")
          ? await this._hashToken(row.device_secret)
          : row.device_secret;
        if (nextGw !== row.gateway_token || nextSec !== row.device_secret) {
          this.sql.exec(
            "UPDATE devices SET gateway_token = ?, device_secret = ? WHERE device_id = ?",
            nextGw,
            nextSec,
            row.device_id
          );
        }
      }
      const cliRows = this.sql.exec("SELECT client_id, client_secret FROM oauth_clients").toArray();
      for (const row of cliRows) {
        if (row.client_secret && !row.client_secret.startsWith("sha256:")) {
          this.sql.exec(
            "UPDATE oauth_clients SET client_secret = ? WHERE client_id = ?",
            await this._hashToken(row.client_secret),
            row.client_id
          );
        }
      }
      const codeRows = this.sql.exec("SELECT code FROM oauth_codes").toArray();
      for (const row of codeRows) {
        if (row.code && !row.code.startsWith("sha256:")) {
          this.sql.exec(
            "UPDATE oauth_codes SET code = ? WHERE code = ?",
            await this._hashToken(row.code),
            row.code
          );
        }
      }
      const tokRows = this.sql.exec("SELECT token FROM oauth_tokens").toArray();
      for (const row of tokRows) {
        if (row.token && !row.token.startsWith("sha256:")) {
          this.sql.exec(
            "UPDATE oauth_tokens SET token = ? WHERE token = ?",
            await this._hashToken(row.token),
            row.token
          );
        }
      }
      const rtRows = this.sql.exec("SELECT refresh_token FROM oauth_refresh_tokens").toArray();
      for (const row of rtRows) {
        if (row.refresh_token && !row.refresh_token.startsWith("sha256:")) {
          this.sql.exec(
            "UPDATE oauth_refresh_tokens SET refresh_token = ? WHERE refresh_token = ?",
            await this._hashToken(row.refresh_token),
            row.refresh_token
          );
        }
      }
      this._setSetting("_schema_ver", "4");
      this._credsMigrated = true;
    })();
    try {
      await this._migratePromise;
    } finally {
      this._migratePromise = null;
    }
  }

  async _verifyStoredSecret(candidate, stored) {
    if (typeof candidate !== "string" || typeof stored !== "string" || !candidate || !stored) return false;
    if (stored.startsWith("sha256:")) {
      return await timingSafeEqualStr(await this._hashToken(candidate), stored);
    }
    return await timingSafeEqualStr(candidate, stored);
  }

  async _rawSha256FromStored(stored) {
    if (!stored) return "";
    return stored.startsWith("sha256:") ? stored.slice("sha256:".length) : await sha256Base64Url(stored);
  }

  _getSetting(key) {
    const rows = this.sql.exec("SELECT value FROM settings WHERE key = ?", key).toArray();
    return rows.length ? rows[0].value : null;
  }

  _setSetting(key, value) {
    this.sql.exec(
      "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
      key,
      String(value)
    );
  }

  async _ensureAdminInit() {
    let hash = this._getSetting("admin_pw_hash");
    let ver = Number(this._getSetting("admin_pw_version") || "1");
    if (!hash && this.env.ADMIN_PASSWORD) {
      hash = await pbkdf2Hash(this.env.ADMIN_PASSWORD);
      this._setSetting("admin_pw_hash", hash);
      this._setSetting("admin_pw_version", String(ver));
    }
    this._cachedPwVer = ver;
    return { hash, ver };
  }

  async getAdminPwVersion() {
    if (this._cachedPwVer !== null) {
      return { pwVersion: this._cachedPwVer };
    }
    const { ver } = await this._ensureAdminInit();
    return { pwVersion: ver };
  }

  _rateLimitDenied(row, now) {
    return { allowed: false, count: row.count, retryAfterSec: Math.max(1, Math.ceil((row.reset_at - now) / 1000)) };
  }

  _checkRateLimit(cleanBucket, limit = 10, windowMs = 15 * 60 * 1000, peekOnly = false) {
    const cleanLimit = Math.max(1, Number(limit || 10));
    const cleanWindow = Math.max(1000, Number(windowMs || 15 * 60 * 1000));
    const now = Date.now();
    if (peekOnly) {
      const rows = this.sql.exec("SELECT count, reset_at FROM rate_limits WHERE bucket = ?", cleanBucket).toArray();
      if (rows.length && rows[0].reset_at > now && rows[0].count >= cleanLimit) return this._rateLimitDenied(rows[0], now);
      return { allowed: true };
    }
    this.sql.exec("DELETE FROM rate_limits WHERE reset_at <= ?", now);
    const rows = this.sql.exec("SELECT count, reset_at FROM rate_limits WHERE bucket = ?", cleanBucket).toArray();
    if (rows.length && rows[0].count >= cleanLimit) return this._rateLimitDenied(rows[0], now);
    if (rows.length) {
      this.sql.exec("UPDATE rate_limits SET count = count + 1 WHERE bucket = ?", cleanBucket);
    } else {
      this.sql.exec("INSERT INTO rate_limits (bucket, count, reset_at) VALUES (?, 1, ?)", cleanBucket, now + cleanWindow);
    }
    return { allowed: true };
  }

  _hasDevice(id) {
    return this.sql.exec("SELECT device_id FROM devices WHERE device_id = ?", id).toArray().length > 0;
  }

  _deleteDeviceOAuth(id) {
    for (const table of ["oauth_codes", "oauth_tokens", "oauth_refresh_tokens", "oauth_pairing_codes"]) {
      this.sql.exec(`DELETE FROM ${table} WHERE device_id = ?`, id);
    }
  }

  async checkRateLimitRpc(bucket, limit = 10, windowMs = 15 * 60 * 1000, peekOnly = false) {
    const cleanBucket = String(bucket || "");
    if (!cleanBucket) return { allowed: false, retryAfterSec: 60 };
    return this._checkRateLimit(cleanBucket, limit, windowMs, peekOnly);
  }

  async resetRateLimitRpc(bucket) {
    const cleanBucket = String(bucket || "");
    if (cleanBucket) this.sql.exec("DELETE FROM rate_limits WHERE bucket = ?", cleanBucket);
    return { ok: true };
  }

  async getDeviceAuthMeta(deviceId) {
    await this._ensureCredentialsMigrated();
    const id = String(deviceId || "").trim();
    if (!DEVICE_ID_RE.test(id)) return { exists: false };
    const rows = this.sql
      .exec("SELECT device_id, name, gateway_token, device_secret, token_epoch, created_at FROM devices WHERE device_id = ?", id)
      .toArray();
    if (!rows.length) return { exists: false };
    const dev = rows[0];
    return {
      exists: true,
      deviceId: dev.device_id,
      name: dev.name,
      tokenEpoch: Number(dev.token_epoch || dev.created_at || 1000),
      gatewayTokenHash: await this._rawSha256FromStored(dev.gateway_token),
      deviceSecretHash: await this._rawSha256FromStored(dev.device_secret),
    };
  }

  async verifyGatewayToken(deviceId, token) {
    await this._ensureCredentialsMigrated();
    const id = String(deviceId || "").trim();
    if (!DEVICE_ID_RE.test(id) || typeof token !== "string" || !token) return { valid: false };
    const rows = this.sql.exec("SELECT gateway_token FROM devices WHERE device_id = ?", id).toArray();
    if (!rows.length) return { valid: false };
    return { valid: await this._verifyStoredSecret(token, rows[0].gateway_token) };
  }

  async verifyOpaqueToken(token, deviceId) {
    await this._ensureCredentialsMigrated();
    if (!token || !deviceId || !DEVICE_ID_RE.test(String(deviceId))) return { valid: false };
    const devRows = this.sql.exec("SELECT gateway_token FROM devices WHERE device_id = ?", deviceId).toArray();
    if (!devRows.length) return { valid: false };
    if (await this._verifyStoredSecret(token, devRows[0].gateway_token)) {
      return { valid: true, via: "gateway_token" };
    }
    if (typeof token === "string" && token.startsWith("sha256:")) {
      return { valid: false };
    }
    const tokHash = await this._hashToken(token);
    const tokRows = this.sql
      .exec("SELECT expires_at FROM oauth_tokens WHERE token = ? AND device_id = ?", tokHash, deviceId)
      .toArray();
    if (tokRows.length && Date.now() < tokRows[0].expires_at) {
      return { valid: true, via: "oauth" };
    }
    return { valid: false };
  }

  async deleteDevice(deviceId) {
    await this._ensureCredentialsMigrated();
    const id = String(deviceId || "").trim();
    if (!DEVICE_ID_RE.test(id)) return { ok: false, status: 400, error: "Invalid deviceId" };
    if (!this._hasDevice(id)) return { ok: false, status: 404, error: "Device not found" };
    this.sql.exec("DELETE FROM devices WHERE device_id = ?", id);
    this._deleteDeviceOAuth(id);
    return { ok: true };
  }

  _cleanupExpiredOAuth(now = Date.now()) {
    for (const table of ["oauth_codes", "oauth_tokens", "oauth_refresh_tokens", "oauth_pairing_codes"]) {
      this.sql.exec(`DELETE FROM ${table} WHERE expires_at <= ?`, now);
    }
  }

  _generatePairingCode() {
    const bytes = new Uint8Array(8);
    crypto.getRandomValues(bytes);
    let chars = "";
    for (let i = 0; i < 8; i++) {
      chars += PAIRING_ALPHABET[bytes[i] & 31];
    }
    return `${chars.slice(0, 4)}-${chars.slice(4, 8)}`;
  }

  _normalizePairingCode(raw) {
    const clean = String(raw || "").trim().toUpperCase().replace(/[^A-Z0-9]/g, "");
    if (clean.length !== 8) return "";
    return `${clean.slice(0, 4)}-${clean.slice(4, 8)}`;
  }

  async createPairingCode(deviceId) {
    await this._ensureCredentialsMigrated();
    const id = String(deviceId || "").trim();
    if (!DEVICE_ID_RE.test(id)) return { ok: false, status: 400, error: "Invalid deviceId" };
    const rows = this.sql.exec("SELECT device_id FROM devices WHERE device_id = ?", id).toArray();
    if (!rows.length) return { ok: false, status: 404, error: "Device not found" };

    const now = Date.now();
    this._cleanupExpiredOAuth(now);
    const code = this._generatePairingCode();
    const codeHash = await this._hashToken(code);
    const expiresAt = now + 120 * 1000;
    this.sql.exec(
      "INSERT INTO oauth_pairing_codes (code_hash, device_id, expires_at, created_at) VALUES (?, ?, ?, ?)",
      codeHash,
      id,
      expiresAt,
      now
    );
    this.sql.exec(
      "DELETE FROM oauth_pairing_codes WHERE device_id = ? AND code_hash NOT IN (SELECT code_hash FROM oauth_pairing_codes WHERE device_id = ? ORDER BY created_at DESC LIMIT 5)",
      id,
      id
    );
    return { ok: true, code, expiresAt, ttlSec: 120 };
  }

  async consumePairingCode(deviceId, rawSecret) {
    await this._ensureCredentialsMigrated();
    const id = String(deviceId || "").trim();
    if (!DEVICE_ID_RE.test(id)) return { ok: false };
    const norm = this._normalizePairingCode(rawSecret);
    if (!norm) return { ok: false };
    const now = Date.now();
    const codeHash = await this._hashToken(norm);
    const cur = this.sql.exec(
      "DELETE FROM oauth_pairing_codes WHERE code_hash = ? AND device_id = ? AND expires_at > ?",
      codeHash,
      id,
      now
    );
    this._cleanupExpiredOAuth(now);
    return { ok: (cur?.rowsWritten || 0) === 1 };
  }

  async _hashToken(raw) {
    return `sha256:${await sha256Base64Url(raw)}`;
  }

  _validateAuthorizeParams({ client_id, redirect_uri, code_challenge, code_challenge_method }) {
    const clientId = String(client_id || "").trim();
    const redirectUri = String(redirect_uri || "");
    const codeChallenge = String(code_challenge || "");
    const method = String(code_challenge_method || "");

    if (!clientId) {
      return { ok: false, status: 400, error: "invalid_client", error_description: "Missing client_id" };
    }

    const checkOptionalPkce = () => {
      if (!codeChallenge && !method) return null;
      if (method !== "S256" || codeChallenge.length < 32 || codeChallenge.length > 256) {
        return {
          ok: false,
          status: 400,
          error: "invalid_request",
          error_description: "PKCE with code_challenge_method=S256 is required",
        };
      }
      return null;
    };

    const clientRows = this.sql
      .exec(
        "SELECT client_id, client_name, client_secret, token_endpoint_auth_method, redirect_uris FROM oauth_clients WHERE client_id = ?",
        clientId
      )
      .toArray();
    if (clientRows.length) {
      const cli = clientRows[0];
      let registeredUris = [];
      try {
        const parsed = JSON.parse(cli.redirect_uris || "[]");
        if (Array.isArray(parsed)) registeredUris = parsed;
      } catch {}

      if (!redirectUri || !isAllowedRedirectUri(redirectUri) || !registeredUris.includes(redirectUri)) {
        return {
          ok: false,
          status: 400,
          error: "invalid_redirect_uri",
          error_description: "redirect_uri is missing, disallowed, or not registered for this client",
        };
      }

      const isConfidential = Boolean(cli.client_secret) || (cli.token_endpoint_auth_method && cli.token_endpoint_auth_method !== "none");
      if (!isConfidential) {
        if (method !== "S256" || codeChallenge.length < 32 || codeChallenge.length > 256) {
          return {
            ok: false,
            status: 400,
            error: "invalid_request",
            error_description: "PKCE with code_challenge_method=S256 is required",
          };
        }
      } else {
        const pkceErr = checkOptionalPkce();
        if (pkceErr) return pkceErr;
      }

      return {
        ok: true,
        client_name: cli.client_name || "MCP Client",
        is_confidential: isConfidential,
        has_pkce: Boolean(codeChallenge),
      };
    }

    // Support static device_id client credentials when redirecting back to official Google OAuth relay URIs
    if (DEVICE_ID_RE.test(clientId)) {
      const devRows = this.sql.exec("SELECT device_id FROM devices WHERE device_id = ?", clientId).toArray();
      if (devRows.length) {
        if (!isGoogleOAuthRedirectUri(redirectUri)) {
          return {
            ok: false,
            status: 400,
            error: "invalid_redirect_uri",
            error_description: "redirect_uri is missing or not an allowed Google OAuth redirect URI",
          };
        }
        const pkceErr = checkOptionalPkce();
        if (pkceErr) return pkceErr;
        return {
          ok: true,
          client_name: "Static MCP Client",
          is_confidential: true,
          has_pkce: Boolean(codeChallenge),
        };
      }
    }

    return { ok: false, status: 400, error: "invalid_client", error_description: "Unknown client_id" };
  }

  async fetch(request) {
    await this._ensureCredentialsMigrated();
    const url = new URL(request.url);
    const p = url.pathname;
    const json = (data, status = 200) =>
      new Response(JSON.stringify(data), { status, headers: { "Content-Type": "application/json" } });
    const oauthErr = (error, error_description, status = 400) => json({ error, error_description }, status);

    try {
      // ---- Rate Limiting ----
      if (p === "/rate-limit/check" && request.method === "POST") {
        const body = await readBodyJson(request);
        const bucket = String(body.bucket || "");
        if (!bucket) return json({ error: "Missing bucket" }, 400);
        return json(this._checkRateLimit(bucket, body.limit, body.windowMs, Boolean(body.peekOnly)));
      }

      if (p === "/rate-limit/reset" && request.method === "POST") {
        const body = await readBodyJson(request);
        const bucket = String(body.bucket || "");
        if (bucket) this.sql.exec("DELETE FROM rate_limits WHERE bucket = ?", bucket);
        return json({ ok: true });
      }

      // ---- Admin Auth ----
      if (p === "/admin/verify" && request.method === "POST") {
        const { password } = await readBodyJson(request);
        const { hash, ver } = await this._ensureAdminInit();
        const ok = hash ? await verifyPbkdf2(String(password || ""), hash) : false;
        return json({ ok, pwVersion: ver });
      }

      if (p === "/admin/pw-version" && request.method === "GET") {
        const { ver } = await this._ensureAdminInit();
        return json({ pwVersion: ver });
      }

      if (p === "/admin/change-password" && request.method === "POST") {
        const { currentPassword, newPassword } = await readBodyJson(request);
        const { hash, ver } = await this._ensureAdminInit();
        if (!hash || !(await verifyPbkdf2(String(currentPassword || ""), hash))) {
          return json({ error: "Current password is incorrect" }, 403);
        }
        if (String(newPassword || "").length < 8) {
          return json({ error: "New password must be at least 8 characters" }, 400);
        }
        const newHash = await pbkdf2Hash(String(newPassword));
        const newVer = ver + 1;
        this._setSetting("admin_pw_hash", newHash);
        this._setSetting("admin_pw_version", String(newVer));
        this._cachedPwVer = newVer;
        return json({ ok: true, pwVersion: newVer });
      }

      // ---- Device Registry ----
      if (p === "/devices/register" && request.method === "POST") {
        const body = await readBodyJson(request);
        const now = Date.now();
        const reqId = String(body.deviceId || "").trim();
        const reqSecret = String(body.deviceSecret || "");
        const rawName = typeof body.name === "string" ? body.name.trim().slice(0, 64) : "";
        const explicitName = Boolean(body.explicitName);
        const name = rawName || "my-pc";

        if (reqId && !DEVICE_ID_RE.test(reqId)) {
          return json({ error: "Invalid deviceId format" }, 400);
        }

        if (reqId) {
          const existing = this.sql.exec("SELECT * FROM devices WHERE device_id = ?", reqId).toArray();
          if (existing.length) {
            const dev = existing[0];
            let issuedDeviceSecret = "";
            let deviceSecretHash = "";
            if (dev.device_secret) {
              if (!(await this._verifyStoredSecret(reqSecret, dev.device_secret))) {
                return json({ error: "Device credential mismatch" }, 403);
              }
              deviceSecretHash = await this._rawSha256FromStored(dev.device_secret);
            } else {
              issuedDeviceSecret = randomToken(24);
              deviceSecretHash = await sha256Base64Url(issuedDeviceSecret);
              this.sql.exec("UPDATE devices SET device_secret = ? WHERE device_id = ?", `sha256:${deviceSecretHash}`, reqId);
            }
            const nextName = (explicitName && rawName) || !dev.name ? name : dev.name;
            const epoch = Number(dev.token_epoch || dev.created_at || 1000);
            this.sql.exec("UPDATE devices SET last_seen = ?, name = ? WHERE device_id = ?", now, nextName, reqId);
            const resPayload = {
              deviceId: dev.device_id,
              name: nextName,
              hasGatewayToken: Boolean(dev.gateway_token),
              tokenEpoch: epoch,
              gatewayTokenHash: await this._rawSha256FromStored(dev.gateway_token),
              deviceSecretHash,
            };
            if (issuedDeviceSecret) resPayload.deviceSecret = issuedDeviceSecret;
            return json(resPayload);
          }
        }

        const deviceId = reqId || `dev_${randomHex(5)}`;
        const gatewayToken = randomToken(24);
        const deviceSecret = randomToken(24);
        const gatewayTokenHash = await sha256Base64Url(gatewayToken);
        const deviceSecretHash = await sha256Base64Url(deviceSecret);
        const tokenEpoch = Math.max(now, 1000);
        this.sql.exec(
          "INSERT INTO devices (device_id, name, gateway_token, device_secret, token_epoch, created_at, last_seen) VALUES (?, ?, ?, ?, ?, ?, ?)",
          deviceId,
          name,
          `sha256:${gatewayTokenHash}`,
          `sha256:${deviceSecretHash}`,
          tokenEpoch,
          now,
          now
        );
        return json({
          deviceId,
          name,
          gatewayToken,
          deviceSecret,
          tokenEpoch,
          gatewayTokenHash,
          deviceSecretHash,
        });
      }

      if (p === "/devices/verify-client" && request.method === "POST") {
        const body = await readBodyJson(request);
        const deviceId = String(body.deviceId || "").trim();
        const deviceSecret = String(body.deviceSecret || "");

        if (!DEVICE_ID_RE.test(deviceId)) {
          return json({ error: "Invalid deviceId" }, 400);
        }
        const rows = this.sql
          .exec("SELECT device_id, name, gateway_token, device_secret, token_epoch, created_at FROM devices WHERE device_id = ?", deviceId)
          .toArray();
        if (!rows.length) {
          return json({ error: "Device not found" }, 404);
        }
        const dev = rows[0];
        if (!(await this._verifyStoredSecret(deviceSecret, dev.device_secret))) {
          return json({ error: "Device credential mismatch" }, 403);
        }
        this.sql.exec("UPDATE devices SET last_seen = ? WHERE device_id = ?", Date.now(), deviceId);
        return json({
          ok: true,
          deviceId: dev.device_id,
          name: dev.name,
          tokenEpoch: Number(dev.token_epoch || dev.created_at || 1000),
          gatewayTokenHash: await this._rawSha256FromStored(dev.gateway_token),
          deviceSecretHash: await this._rawSha256FromStored(dev.device_secret),
        });
      }

      if (p === "/devices" && request.method === "GET") {
        const rows = this.sql
          .exec("SELECT device_id, name, created_at, last_seen FROM devices ORDER BY created_at DESC")
          .toArray();
        return json({ devices: rows });
      }

      const devMatch = p.match(/^\/devices\/([^/]+)(?:\/(rotate-token))?$/);
      if (devMatch) {
        const id = safeDecodeSeg(devMatch[1]);
        const action = devMatch[2] || "";
        if (!id || !DEVICE_ID_RE.test(id)) {
          return json({ error: "Invalid deviceId" }, 400);
        }

        if (!action && request.method === "GET") {
          const rows = this.sql
            .exec("SELECT device_id, name, gateway_token, created_at, last_seen FROM devices WHERE device_id = ?", id)
            .toArray();
          if (!rows.length) return json({ error: "Device not found" }, 404);
          const row = rows[0];
          return json({
            device: {
              device_id: row.device_id,
              name: row.name,
              has_gateway_token: Boolean(row.gateway_token),
              created_at: row.created_at,
              last_seen: row.last_seen,
            },
          });
        }

        if (!action && request.method === "PATCH") {
          const body = await readBodyJson(request);
          const name = typeof body.name === "string" ? body.name.trim() : "";
          if (!name || name.length > 64) {
            return json({ error: "设备名称长度需在 1 到 64 个字符之间" }, 400);
          }
          if (!this._hasDevice(id)) return json({ error: "Device not found" }, 404);
          this.sql.exec("UPDATE devices SET name = ? WHERE device_id = ?", name, id);
          return json({ ok: true, deviceId: id, name });
        }

        if (action === "rotate-token" && request.method === "POST") {
          const rows = this.sql.exec("SELECT device_id, token_epoch, created_at FROM devices WHERE device_id = ?", id).toArray();
          if (!rows.length) return json({ error: "Device not found" }, 404);
          const gatewayToken = randomToken(24);
          const gatewayTokenHash = await sha256Base64Url(gatewayToken);
          const prevEpoch = Number(rows[0].token_epoch || rows[0].created_at || 0);
          const nextEpoch = Math.max(prevEpoch + 1, Date.now());
          this.sql.exec("UPDATE devices SET gateway_token = ?, token_epoch = ? WHERE device_id = ?", `sha256:${gatewayTokenHash}`, nextEpoch, id);
          this._deleteDeviceOAuth(id);
          return json({
            deviceId: id,
            gatewayToken,
            tokenEpoch: nextEpoch,
            gatewayTokenHash,
          });
        }

        if (!action && request.method === "DELETE") {
          if (!this._hasDevice(id)) return json({ error: "Device not found" }, 404);
          this.sql.exec("DELETE FROM devices WHERE device_id = ?", id);
          this._deleteDeviceOAuth(id);
          return json({ ok: true });
        }
      }

      // ---- OAuth 2.1 + PKCE ----
      if (p === "/oauth/register" && request.method === "POST") {
        const body = await readBodyJson(request);
        const rawUris = body.redirect_uris;
        if (
          !Array.isArray(rawUris) ||
          rawUris.length < 1 ||
          rawUris.length > 20 ||
          !rawUris.every((u) => isAllowedRedirectUri(u))
        ) {
          return json(
            {
              error: "invalid_redirect_uri",
              error_description: "redirect_uris must contain 1-20 valid https or localhost http URIs",
            },
            400
          );
        }
        const reqAuthMethod = body.token_endpoint_auth_method == null ? "none" : String(body.token_endpoint_auth_method);
        if (!ALLOWED_AUTH_METHODS.has(reqAuthMethod)) {
          return json(
            {
              error: "invalid_client_metadata",
              error_description: "Unsupported token_endpoint_auth_method",
            },
            400
          );
        }
        const isConfidential = reqAuthMethod === "client_secret_post" || reqAuthMethod === "client_secret_basic";
        const clientSecret = isConfidential ? randomToken(32) : "";
        const redirectUris = [...new Set(rawUris)];
        const clientId = `dcr_${randomToken(9)}`;
        const clientName = String(body.client_name || "MCP Client").slice(0, 80);

        const now = Date.now();
        this._cleanupExpiredOAuth(now);
        const existingClients = Number(
          this.sql.exec("SELECT COUNT(*) AS cnt FROM oauth_clients").toArray()[0]?.cnt || 0
        );
        if (existingClients >= 200) {
          const excess = existingClients - 199;
          this.sql.exec(
            `DELETE FROM oauth_clients
             WHERE client_id IN (
               SELECT client_id FROM oauth_clients
               WHERE client_id NOT IN (
                 SELECT DISTINCT client_id FROM oauth_refresh_tokens WHERE expires_at > ?
                 UNION
                 SELECT DISTINCT client_id FROM oauth_codes WHERE expires_at > ?
               )
               ORDER BY created_at ASC, client_id ASC
               LIMIT ?
             )`,
            now,
            now,
            excess
          );
          const remainingClients = Number(
            this.sql.exec("SELECT COUNT(*) AS cnt FROM oauth_clients").toArray()[0]?.cnt || 0
          );
          if (remainingClients >= 200) {
            return json(
              {
                error: "temporarily_unavailable",
                error_description: "Active bound OAuth client capacity reached",
              },
              503
            );
          }
        }
        this.sql.exec(
          "INSERT INTO oauth_clients (client_id, client_name, client_secret, token_endpoint_auth_method, redirect_uris, created_at) VALUES (?, ?, ?, ?, ?, ?)",
          clientId,
          clientName,
          clientSecret ? await this._hashToken(clientSecret) : "",
          reqAuthMethod,
          JSON.stringify(redirectUris),
          now
        );
        const resPayload = {
          client_id: clientId,
          client_id_issued_at: Math.floor(now / 1000),
          client_name: clientName,
          redirect_uris: redirectUris,
          grant_types: ["authorization_code", "refresh_token"],
          response_types: ["code"],
          token_endpoint_auth_method: reqAuthMethod,
        };
        if (isConfidential) {
          resPayload.client_secret = clientSecret;
          resPayload.client_secret_expires_at = 0;
        }
        return json(resPayload, 201);
      }

      if (p === "/oauth/validate-authorize" && request.method === "POST") {
        const body = await readBodyJson(request);
        const check = this._validateAuthorizeParams(body);
        if (!check.ok) {
          return json({ error: check.error, error_description: check.error_description }, check.status);
        }
        return json({
          ok: true,
          client_name: check.client_name,
          is_confidential: check.is_confidential,
          has_pkce: check.has_pkce,
        });
      }

      if (p === "/oauth/code" && request.method === "POST") {
        const body = await readBodyJson(request);
        const check = this._validateAuthorizeParams(body);
        if (!check.ok) {
          return json({ error: check.error, error_description: check.error_description }, check.status);
        }

        const deviceId = String(body.device_id || "").trim();
        if (!DEVICE_ID_RE.test(deviceId)) {
          return json({ error: "invalid_request", error_description: "Invalid device_id" }, 400);
        }
        const devRows = this.sql.exec("SELECT device_id FROM devices WHERE device_id = ?", deviceId).toArray();
        if (!devRows.length) {
          return json({ error: "invalid_request", error_description: "Unknown device_id" }, 400);
        }

        this._cleanupExpiredOAuth();
        const code = randomToken(24);
        const codeHash = await this._hashToken(code);
        const codeChallenge = String(body.code_challenge || "");
        this.sql.exec(
          `INSERT INTO oauth_codes
           (code, client_id, device_id, redirect_uri, code_challenge, code_challenge_method, scope, expires_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
          codeHash,
          String(body.client_id),
          deviceId,
          String(body.redirect_uri),
          codeChallenge,
          codeChallenge ? "S256" : "",
          String(body.scope || "mcp:tools mcp:resources"),
          Date.now() + 5 * 60 * 1000
        );
        return json({ code });
      }

      if (p === "/oauth/exchange" && request.method === "POST") {
        const body = await readBodyJson(request);
        const grantType = String(body.grant_type || "authorization_code");
        const now = Date.now();
        this._cleanupExpiredOAuth(now);

        const issueTokenPair = async (clientId, deviceId, scope, replaceRefreshKey = "", tokenEpoch = 1000) => {
          const accessExpiresIn = 7 * 24 * 3600;
          const refreshExpiresIn = 30 * 24 * 3600;
          const secret = typeof this.env?.SESSION_SECRET === "string" && this.env.SESSION_SECRET.length >= 32
            ? this.env.SESSION_SECRET
            : null;
          let accessToken;
          let accessHash = "";
          if (secret) {
            accessToken = await signStatelessAccessToken(
              {
                d: deviceId,
                c: clientId,
                e: Number(tokenEpoch || 1000),
                exp: now + accessExpiresIn * 1000,
                s: scope,
              },
              secret
            );
          } else {
            accessToken = `gmcp_at_${randomToken(32)}`;
            accessHash = await this._hashToken(accessToken);
          }
          const refreshToken = `gmcp_rt_${randomToken(32)}`;
          const refreshHash = await this._hashToken(refreshToken);

          if (replaceRefreshKey) {
            const del = this.sql.exec(
              "DELETE FROM oauth_refresh_tokens WHERE refresh_token = ?",
              replaceRefreshKey
            );
            if (del && del.rowsWritten === 0) {
              return null;
            }
          }
          if (!secret) {
            this.sql.exec(
              "INSERT INTO oauth_tokens (token, client_id, device_id, scope, expires_at) VALUES (?, ?, ?, ?, ?)",
              accessHash,
              clientId,
              deviceId,
              scope,
              now + accessExpiresIn * 1000
            );
            this.sql.exec(
              "DELETE FROM oauth_tokens WHERE device_id = ? AND token NOT IN (SELECT token FROM oauth_tokens WHERE device_id = ? ORDER BY expires_at DESC LIMIT 10)",
              deviceId,
              deviceId
            );
          }
          this.sql.exec(
            "INSERT INTO oauth_refresh_tokens (refresh_token, client_id, device_id, scope, expires_at) VALUES (?, ?, ?, ?, ?)",
            refreshHash,
            clientId,
            deviceId,
            scope,
            now + refreshExpiresIn * 1000
          );
          this.sql.exec(
            "DELETE FROM oauth_refresh_tokens WHERE device_id = ? AND refresh_token NOT IN (SELECT refresh_token FROM oauth_refresh_tokens WHERE device_id = ? ORDER BY expires_at DESC LIMIT 10)",
            deviceId,
            deviceId
          );
          return {
            access_token: accessToken,
            token_type: "Bearer",
            expires_in: accessExpiresIn,
            refresh_token: refreshToken,
            scope,
          };
        };

        if (grantType === "refresh_token") {
          const rt = String(body.refresh_token || "");
          if (!rt || rt.startsWith("sha256:")) {
            return json({ error: "invalid_grant", error_description: "Invalid or expired refresh_token" }, 400);
          }
          const rtHash = await this._hashToken(rt);
          const rtRows = this.sql
            .exec("SELECT * FROM oauth_refresh_tokens WHERE refresh_token = ?", rtHash)
            .toArray();
          if (!rtRows.length || now > rtRows[0].expires_at) {
            return json({ error: "invalid_grant", error_description: "Invalid or expired refresh_token" }, 400);
          }
          const r = rtRows[0];
          if (body.client_id && String(body.client_id) !== r.client_id) {
            return json({ error: "invalid_grant", error_description: "client_id mismatch" }, 400);
          }
          const devExists = this.sql
            .exec("SELECT device_id, gateway_token, token_epoch, created_at FROM devices WHERE device_id = ?", r.device_id)
            .toArray();
          if (!devExists.length) {
            return oauthErr("invalid_grant", "Device no longer exists");
          }
          const cliRows = this.sql
            .exec("SELECT client_secret, token_endpoint_auth_method FROM oauth_clients WHERE client_id = ?", r.client_id)
            .toArray();
          if (cliRows.length) {
            if (
              cliRows[0].client_secret ||
              (cliRows[0].token_endpoint_auth_method && cliRows[0].token_endpoint_auth_method !== "none")
            ) {
              if (!(await this._verifyStoredSecret(String(body.client_secret || ""), cliRows[0].client_secret))) {
                return json({ error: "invalid_client", error_description: "Invalid client_secret" }, 401);
              }
            }
          } else if (r.client_id === r.device_id) {
            if (!(await this._verifyStoredSecret(String(body.client_secret || ""), devExists[0].gateway_token))) {
              return json({ error: "invalid_client", error_description: "Invalid client_secret" }, 401);
            }
          } else {
            return json({ error: "invalid_client", error_description: "Unknown or evicted client_id" }, 401);
          }
          const epoch = Number(devExists[0].token_epoch || devExists[0].created_at || 1000);
          const rotated = await issueTokenPair(
            r.client_id,
            r.device_id,
            r.scope || "mcp:tools mcp:resources",
            r.refresh_token,
            epoch
          );
          if (!rotated) {
            return oauthErr("invalid_grant", "Refresh token already used");
          }
          return json(rotated);
        }

        if (grantType === "client_credentials") {
          const devId = String(body.client_id || "");
          const secret = String(body.client_secret || "");
          const devRows = this.sql.exec("SELECT gateway_token, token_epoch, created_at FROM devices WHERE device_id = ?", devId).toArray();
          if (!devRows.length || !(await this._verifyStoredSecret(secret, devRows[0].gateway_token))) {
            return oauthErr("invalid_client", "Invalid client credentials", 401);
          }
          const epoch = Number(devRows[0].token_epoch || devRows[0].created_at || 1000);
          return json(await issueTokenPair(devId, devId, String(body.scope || "mcp:tools mcp:resources"), "", epoch));
        }

        if (grantType !== "authorization_code") {
          return json({ error: "unsupported_grant_type" }, 400);
        }

        const rawCode = String(body.code || "");
        if (!rawCode || rawCode.startsWith("sha256:")) return oauthErr("invalid_grant", "Unknown code");
        const codeHash = await this._hashToken(rawCode);
        const rows = this.sql.exec("SELECT * FROM oauth_codes WHERE code = ?", codeHash).toArray();
        if (!rows.length) return oauthErr("invalid_grant", "Unknown code");
        const rec = rows[0];
        this.sql.exec("DELETE FROM oauth_codes WHERE code = ?", rec.code);

        if (now > rec.expires_at) return oauthErr("invalid_grant", "Code expired");
        if (String(body.client_id || "") !== rec.client_id) return oauthErr("invalid_grant", "client_id mismatch");
        if (String(body.redirect_uri || "") !== rec.redirect_uri) return oauthErr("invalid_grant", "redirect_uri mismatch");

        let clientAuthenticated = false;
        const cliRows = this.sql
          .exec("SELECT client_secret, token_endpoint_auth_method FROM oauth_clients WHERE client_id = ?", rec.client_id)
          .toArray();
        if (cliRows.length) {
          const cli = cliRows[0];
          if (cli.client_secret || (cli.token_endpoint_auth_method && cli.token_endpoint_auth_method !== "none")) {
            if (!(await this._verifyStoredSecret(String(body.client_secret || ""), cli.client_secret))) {
              return oauthErr("invalid_client", "Invalid client_secret", 401);
            }
            clientAuthenticated = true;
          }
        } else if (rec.client_id === rec.device_id) {
          const devRows = this.sql.exec("SELECT gateway_token FROM devices WHERE device_id = ?", rec.device_id).toArray();
          if (!devRows.length || !(await this._verifyStoredSecret(String(body.client_secret || ""), devRows[0].gateway_token))) {
            return oauthErr("invalid_client", "Invalid client_secret", 401);
          }
          clientAuthenticated = true;
        } else {
          return oauthErr("invalid_client", "Unknown client_id", 401);
        }

        if (rec.code_challenge) {
          if (rec.code_challenge_method !== "S256") return oauthErr("invalid_grant", "PKCE S256 required");
          const verifier = String(body.code_verifier || "");
          if (!verifier) return oauthErr("invalid_grant", "Missing code_verifier");
          const challenge = await sha256Base64Url(verifier);
          if (!(await timingSafeEqualStr(challenge, rec.code_challenge))) {
            return oauthErr("invalid_grant", "PKCE verification failed");
          }
        } else if (!clientAuthenticated) {
          return oauthErr("invalid_grant", "PKCE S256 required");
        }

        const devExists = this.sql.exec("SELECT device_id, token_epoch, created_at FROM devices WHERE device_id = ?", rec.device_id).toArray();
        if (!devExists.length) return oauthErr("invalid_grant", "Device no longer exists");
        const epoch = Number(devExists[0].token_epoch || devExists[0].created_at || 1000);
        return json(await issueTokenPair(rec.client_id, rec.device_id, rec.scope || "mcp:tools mcp:resources", "", epoch));
      }

      if (p === "/oauth/verify-token" && request.method === "POST") {
        const { token, deviceId } = await readBodyJson(request);
        return json(await this.verifyOpaqueToken(token, deviceId));
      }

      return json({ error: "Not found" }, 404);
    } catch (err) {
      if (err instanceof BadJsonError) {
        return json({ error: err.message }, 400);
      }
      console.error("[RegistryHub]", err);
      return json({ error: "Internal server error" }, 500);
    }
  }
}
