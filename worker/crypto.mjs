// Shared WebCrypto helpers for Cloudflare Worker & Durable Objects.

const enc = new TextEncoder();
const dec = new TextDecoder();
const HMAC_KEY_CACHE = new Map();
const MAX_CACHED_KEYS = 32;

function getCachedHmacKey(secret, cacheTag = "hmac") {
  const cacheKey = `${cacheTag}:${secret}`;
  let keyPromise = HMAC_KEY_CACHE.get(cacheKey);
  if (!keyPromise) {
    if (HMAC_KEY_CACHE.size >= MAX_CACHED_KEYS) {
      const oldestKey = HMAC_KEY_CACHE.keys().next().value;
      if (oldestKey !== undefined) HMAC_KEY_CACHE.delete(oldestKey);
    }
    const rawKeyMaterial = cacheTag === "hmac" ? enc.encode(secret) : enc.encode(`${cacheTag}:${secret}`);
    keyPromise = (
      cacheTag === "hmac"
        ? Promise.resolve(rawKeyMaterial)
        : crypto.subtle.digest("SHA-256", rawKeyMaterial).then((d) => new Uint8Array(d))
    )
      .then((bytes) =>
        crypto.subtle.importKey("raw", bytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"])
      )
      .catch((err) => {
        HMAC_KEY_CACHE.delete(cacheKey);
        throw err;
      });
    HMAC_KEY_CACHE.set(cacheKey, keyPromise);
  }
  return keyPromise;
}

export function timingSafeEqualBytes(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array) || a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

export function randomToken(byteLen = 24) {
  const bytes = new Uint8Array(byteLen);
  crypto.getRandomValues(bytes);
  return toBase64Url(bytes);
}

function toBase64Url(bytes) {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function fromBase64Url(str) {
  const b64 = str.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((str.length + 3) % 4);
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export async function sha256Base64Url(input) {
  const digest = await crypto.subtle.digest("SHA-256", enc.encode(String(input)));
  return toBase64Url(new Uint8Array(digest));
}

export async function timingSafeEqualStr(a, b) {
  const da = await crypto.subtle.digest("SHA-256", enc.encode(String(a ?? "")));
  const db = await crypto.subtle.digest("SHA-256", enc.encode(String(b ?? "")));
  const ua = new Uint8Array(da);
  const ub = new Uint8Array(db);
  let diff = 0;
  for (let i = 0; i < ua.length; i++) diff |= ua[i] ^ ub[i];
  return diff === 0;
}

export async function pbkdf2Hash(password, saltBytes = null, iterations = 100000) {
  const salt = saltBytes || crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations },
    key,
    256
  );
  return `pbkdf2$${iterations}$${toBase64Url(salt)}$${toBase64Url(new Uint8Array(bits))}`;
}

export async function verifyPbkdf2(password, stored) {
  const parts = String(stored || "").split("$");
  if (parts.length !== 4 || parts[0] !== "pbkdf2") return false;
  const iterations = Number(parts[1]);
  if (!Number.isInteger(iterations) || iterations < 1000 || iterations > 100000) return false;
  let salt;
  try {
    salt = fromBase64Url(parts[2]);
  } catch {
    return false;
  }
  if (!salt.length) return false;
  try {
    const computed = await pbkdf2Hash(password, salt, iterations);
    return timingSafeEqualStr(computed, stored);
  } catch {
    return false;
  }
}

async function hmacSign(dataStr, secret, cacheTag = "hmac") {
  const key = await getCachedHmacKey(secret, cacheTag);
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(dataStr));
  return toBase64Url(new Uint8Array(sig));
}

async function hmacVerify(dataStr, sigB64Url, secret, cacheTag = "hmac") {
  let sigBytes;
  try {
    sigBytes = fromBase64Url(sigB64Url);
  } catch {
    return false;
  }
  const key = await getCachedHmacKey(secret, cacheTag);
  return await crypto.subtle.verify("HMAC", key, sigBytes, enc.encode(dataStr));
}

export async function createSessionCookie(payload, secret) {
  const jsonB64 = toBase64Url(enc.encode(JSON.stringify(payload)));
  const sig = await hmacSign(jsonB64, secret);
  return `${jsonB64}.${sig}`;
}

export async function verifySessionToken(token, secret) {
  if (!token || !secret) return null;
  const dot = token.indexOf(".");
  if (dot <= 0) return null;
  const jsonB64 = token.slice(0, dot);
  const sig = token.slice(dot + 1);
  if (!(await hmacVerify(jsonB64, sig, secret))) return null;
  try {
    const obj = JSON.parse(dec.decode(fromBase64Url(jsonB64)));
    if (obj.exp && Date.now() > obj.exp) return null;
    return obj;
  } catch {
    return null;
  }
}

export async function signStatelessAccessToken(payload, secret) {
  if (!secret || !payload || typeof payload !== "object") {
    throw new Error("Missing secret or payload for stateless access token");
  }
  const jsonB64 = toBase64Url(enc.encode(JSON.stringify(payload)));
  const sig = await hmacSign(jsonB64, secret, "mcp-at-v2");
  return `gmcp_at_v2.${jsonB64}.${sig}`;
}

export async function verifyStatelessAccessToken(token, secret) {
  if (typeof token !== "string" || !secret || !token.startsWith("gmcp_at_v2.")) {
    return null;
  }
  const body = token.slice("gmcp_at_v2.".length);
  const dot = body.indexOf(".");
  if (dot <= 0 || body.indexOf(".", dot + 1) >= 0) return null;
  const jsonB64 = body.slice(0, dot);
  const sig = body.slice(dot + 1);
  if (!sig) return null;
  if (!(await hmacVerify(jsonB64, sig, secret, "mcp-at-v2"))) return null;
  try {
    const obj = JSON.parse(dec.decode(fromBase64Url(jsonB64)));
    if (!obj || typeof obj !== "object") return null;
    if (!obj.exp || Date.now() >= obj.exp) return null;
    return obj;
  } catch {
    return null;
  }
}

const AES_KEY_CACHE = new Map();
const MAX_CACHED_AES_KEYS = 16;

async function getDerivedAesGcmKey(secret, purpose) {
  if (typeof secret !== "string" || !secret.trim()) return null;
  const cacheKey = `${purpose}:${secret}`;
  let keyPromise = AES_KEY_CACHE.get(cacheKey);
  if (!keyPromise) {
    if (AES_KEY_CACHE.size >= MAX_CACHED_AES_KEYS) {
      const oldestKey = AES_KEY_CACHE.keys().next().value;
      if (oldestKey !== undefined) AES_KEY_CACHE.delete(oldestKey);
    }
    keyPromise = crypto.subtle
      .importKey("raw", enc.encode(secret), "HKDF", false, ["deriveKey"])
      .then((baseKey) =>
        crypto.subtle.deriveKey(
          {
            name: "HKDF",
            hash: "SHA-256",
            salt: enc.encode("gmh-do-ephemeral-v1"),
            info: enc.encode(String(purpose)),
          },
          baseKey,
          { name: "AES-GCM", length: 256 },
          false,
          ["encrypt", "decrypt"]
        )
      )
      .catch((err) => {
        AES_KEY_CACHE.delete(cacheKey);
        throw err;
      });
    AES_KEY_CACHE.set(cacheKey, keyPromise);
  }
  return keyPromise;
}

export async function sealDoPayload(secret, purpose, aadStr, plaintextStr) {
  try {
    const key = await getDerivedAesGcmKey(secret, purpose);
    if (!key) return null;
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: enc.encode(String(aadStr)) },
      key,
      enc.encode(String(plaintextStr))
    );
    return `v1.${toBase64Url(iv)}.${toBase64Url(new Uint8Array(ct))}`;
  } catch {
    return null;
  }
}

export async function openDoPayload(secret, purpose, aadStr, sealedStr) {
  if (typeof sealedStr !== "string" || !sealedStr.startsWith("v1.")) return null;
  const parts = sealedStr.split(".");
  if (parts.length !== 3 || parts[0] !== "v1" || !parts[1] || !parts[2]) return null;
  let iv;
  let ct;
  try {
    iv = fromBase64Url(parts[1]);
    ct = fromBase64Url(parts[2]);
  } catch {
    return null;
  }
  if (iv.length !== 12 || ct.length < 16) return null;
  try {
    const key = await getDerivedAesGcmKey(secret, purpose);
    if (!key) return null;
    const pt = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv, additionalData: enc.encode(String(aadStr)) },
      key,
      ct
    );
    return dec.decode(new Uint8Array(pt));
  } catch {
    return null;
  }
}

export function parseCookies(header) {
  const out = {};
  for (const part of String(header || "").split(";")) {
    const idx = part.indexOf("=");
    if (idx > 0) {
      const key = part.slice(0, idx).trim();
      const rawVal = part.slice(idx + 1).trim();
      try {
        out[key] = decodeURIComponent(rawVal);
      } catch {
        out[key] = rawVal;
      }
    }
  }
  return out;
}
