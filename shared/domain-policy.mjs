// Shared domain blacklist/whitelist policy parser, validator, and evaluator.
// Used by both the Worker Durable Object and the local McpHub client.

export const MAX_DOMAIN_RULES = 200;
export const DEFAULT_BLOCKED_DOMAINS = Object.freeze(["localhost", "127.0.0.1", "::1", "0.0.0.0"]);

export function createDefaultDomainPolicy() {
  return {
    blockedDomains: [...DEFAULT_BLOCKED_DOMAINS],
    allowedDomains: [],
    strictAllowlist: false,
  };
}

/**
 * Normalize a domain/host[:port] or URL rule string into canonical form:
 * - "http://127.0.0.1:3456/foo" -> "127.0.0.1:3456"
 * - "*.Example.ORG" -> "example.org"
 * - "[::1]:8080" -> "[::1]:8080"
 * - "::1" -> "::1"
 * Returns "" if invalid.
 */
const COMPILED_SYMBOL = Symbol("compiledDomainPolicy");

function normalizeHost(rawHost) {
  let host = String(rawHost || "")
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, "");
  const zoneIdx = host.indexOf("%");
  if (zoneIdx >= 0) host = host.slice(0, zoneIdx);
  host = host.replace(/\.+$/, "");
  if (!host) return "";

  const mappedDec = host.match(/^(?:::|(?:0+:){5}|(?:0+:){1,4}:)ffff:(\d{1,3}(?:\.\d{1,3}){3})$/);
  if (mappedDec && parseIpv4Octets(mappedDec[1])) {
    return mappedDec[1];
  }
  const mappedHex = host.match(/^(?:::|(?:0+:){5}|(?:0+:){1,4}:)ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
  if (mappedHex) {
    const hi = parseInt(mappedHex[1], 16);
    const lo = parseInt(mappedHex[2], 16);
    return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
  }
  if (host === "0:0:0:0:0:0:0:0") return "::";
  return host;
}

function parseIpv4Octets(host) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (!m) return null;
  const octets = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
  if (octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return octets;
}

function parseIpv6Hextets(host) {
  if (!host.includes(":") || !/^[0-9a-f:.]+$/.test(host)) return null;
  const halves = host.split("::");
  if (halves.length > 2) return null;
  const expandSide = (side) => {
    if (!side) return [];
    const parts = side.split(":");
    const out = [];
    for (let i = 0; i < parts.length; i++) {
      const p = parts[i];
      if (!p) return null;
      if (p.includes(".")) {
        if (i !== parts.length - 1) return null;
        const v4 = parseIpv4Octets(p);
        if (!v4) return null;
        out.push((v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3]);
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(p)) return null;
        out.push(parseInt(p, 16));
      }
    }
    return out;
  };
  const left = expandSide(halves[0]);
  if (!left) return null;
  if (halves.length === 1) return left.length === 8 ? left : null;
  const right = expandSide(halves[1]);
  if (!right || left.length + right.length >= 8) return null;
  return [...left, ...new Array(8 - left.length - right.length).fill(0), ...right];
}

export function isIpAddress(rawHost) {
  const h = normalizeHost(rawHost);
  return Boolean(h && (parseIpv4Octets(h) || parseIpv6Hextets(h)));
}

function isPrivateOrSpecialIpv4(v4, includeLoopback) {
  const [a, b] = v4;
  return (
    a === 0 ||
    a === 10 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (includeLoopback && a === 127)
  );
}

export function isPrivateOrSpecialIp(rawHost, { includeLoopback = true } = {}) {
  const h = normalizeHost(rawHost);
  if (!h) return false;
  const v4 = parseIpv4Octets(h);
  if (v4) return isPrivateOrSpecialIpv4(v4, includeLoopback);
  const v6 = parseIpv6Hextets(h);
  if (!v6) return false;
  const isZeroPrefix5 = v6[0] === 0 && v6[1] === 0 && v6[2] === 0 && v6[3] === 0 && v6[4] === 0;
  if (isZeroPrefix5 && v6[5] === 0 && v6[6] === 0 && v6[7] === 0) return true; // ::
  if (includeLoopback && isZeroPrefix5 && v6[5] === 0 && v6[6] === 0 && v6[7] === 1) return true; // ::1
  if (isZeroPrefix5 && v6[5] === 0xffff) {
    return isPrivateOrSpecialIpv4(
      [(v6[6] >> 8) & 0xff, v6[6] & 0xff, (v6[7] >> 8) & 0xff, v6[7] & 0xff],
      includeLoopback
    );
  }
  return (v6[0] & 0xfe00) === 0xfc00 || (v6[0] & 0xffc0) === 0xfe80;
}

export function isUrlExplicitlyAllowed(urlStr, policy = {}) {
  const compiled = compileDomainPolicy(policy);
  let parsed;
  try {
    parsed = new URL(String(urlStr));
  } catch {
    return false;
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return false;
  const urlHost = normalizeHost(parsed.hostname);
  if (!urlHost) return false;
  return matchesCompiledMatcher(urlHost, getEffectiveUrlPort(parsed), compiled.allowMatcher);
}

export function normalizeDomainRule(raw) {
  let s = String(raw ?? "").trim();
  if (!s || s.length > 512) return "";

  if (/^https?:\/\//i.test(s)) {
    let parsed;
    try {
      parsed = new URL(s);
    } catch {
      return "";
    }
    const host = normalizeHost(parsed.hostname);
    if (!host || host.length > 253) return "";
    const port = parsed.port ? String(Number(parsed.port)) : "";
    if (port && host.includes(":")) return `[${host}]:${port}`;
    return port ? `${host}:${port}` : host;
  }

  s = s.replace(/^\*\./, "").replace(/^\./, "");
  s = s.split(/[/?#]/, 1)[0].trim().toLowerCase();
  if (!s || s.length > 253 || /[\s;'"<>\\`*]/.test(s)) return "";

  const ipv6WithPort = s.match(/^\[([0-9a-f:.]+)\]:(\d{1,5})$/i);
  if (ipv6WithPort) {
    const portNum = Number(ipv6WithPort[2]);
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) return "";
    try {
      const u = new URL(`http://[${ipv6WithPort[1]}]:${portNum}`);
      const h = normalizeHost(u.hostname);
      if (!h) return "";
      return h.includes(":") ? `[${h}]:${portNum}` : `${h}:${portNum}`;
    } catch {
      return "";
    }
  }

  const ipv6Bracketed = s.match(/^\[([0-9a-f:.]+)\]$/i);
  if (ipv6Bracketed) {
    try {
      const u = new URL(`http://[${ipv6Bracketed[1]}]`);
      return normalizeHost(u.hostname);
    } catch {
      return "";
    }
  }

  const colonCount = (s.match(/:/g) || []).length;
  if (colonCount > 1) {
    // Bare IPv6 address such as "::1" or "::ffff:127.0.0.1"
    if (!/^[0-9a-f:.]+$/i.test(s)) return "";
    try {
      const u = new URL(`http://[${s}]`);
      return normalizeHost(u.hostname);
    } catch {
      return "";
    }
  }

  if (colonCount === 1) {
    const idx = s.indexOf(":");
    const host = s.slice(0, idx).replace(/^\*\./, "").replace(/^\./, "");
    const portRaw = s.slice(idx + 1);
    if (!host || !/^\d{1,5}$/.test(portRaw)) return "";
    const portNum = Number(portRaw);
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) return "";
    try {
      const u = new URL(`http://${host}:${portNum}`);
      const cleanHost = normalizeHost(u.hostname);
      return cleanHost ? `${cleanHost}:${portNum}` : "";
    } catch {
      return "";
    }
  }

  try {
    const u = new URL(`http://${s}`);
    return normalizeHost(u.hostname);
  } catch {
    return "";
  }
}

export function parseDomainRule(rule) {
  const raw = normalizeDomainRule(rule);
  if (!raw) return null;

  const ipv6Port = raw.match(/^\[([^\]]+)\]:(\d+)$/);
  if (ipv6Port) {
    return { raw, host: ipv6Port[1], port: ipv6Port[2] };
  }

  const colonCount = (raw.match(/:/g) || []).length;
  if (colonCount === 1) {
    const idx = raw.indexOf(":");
    return { raw, host: raw.slice(0, idx), port: raw.slice(idx + 1) };
  }

  return { raw, host: raw, port: "" };
}

export function sanitizeDomainList(rawList, max = MAX_DOMAIN_RULES) {
  if (!Array.isArray(rawList)) return [];
  const seen = new Set();
  const out = [];
  for (const item of rawList) {
    if (out.length >= max) break;
    const norm = normalizeDomainRule(item);
    if (!norm || seen.has(norm)) continue;
    seen.add(norm);
    out.push(norm);
  }
  return out;
}

export function sanitizeDomainPolicy(raw, fallback = createDefaultDomainPolicy()) {
  const base = fallback && typeof fallback === "object" ? fallback : createDefaultDomainPolicy();
  const src = raw && typeof raw === "object" && !Array.isArray(raw) ? raw : {};
  return {
    blockedDomains: Array.isArray(src.blockedDomains)
      ? sanitizeDomainList(src.blockedDomains)
      : sanitizeDomainList(base.blockedDomains),
    allowedDomains: Array.isArray(src.allowedDomains)
      ? sanitizeDomainList(src.allowedDomains)
      : sanitizeDomainList(base.allowedDomains),
    strictAllowlist:
      typeof src.strictAllowlist === "boolean" ? src.strictAllowlist : Boolean(base.strictAllowlist),
  };
}

function getEffectiveUrlPort(parsedUrl) {
  if (parsedUrl.port) return parsedUrl.port;
  if (parsedUrl.protocol === "https:") return "443";
  if (parsedUrl.protocol === "http:") return "80";
  return "";
}

export function matchDomainRule(parsedUrl, rule, { matchLoopback127Range = false } = {}) {
  const parsedRule = typeof rule === "string" ? parseDomainRule(rule) : rule;
  if (!parsedRule || !parsedRule.host) return false;

  const urlHost = normalizeHost(parsedUrl.hostname);
  if (!urlHost) return false;

  let hostMatches = urlHost === parsedRule.host || urlHost.endsWith(`.${parsedRule.host}`);
  if (
    !hostMatches &&
    matchLoopback127Range &&
    !parsedRule.port &&
    ((parsedRule.host === "127.0.0.1" && /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(urlHost)) ||
      (parsedRule.host === "0.0.0.0" && urlHost === "::"))
  ) {
    hostMatches = true;
  }
  if (!hostMatches) return false;

  if (parsedRule.port) {
    return getEffectiveUrlPort(parsedUrl) === parsedRule.port;
  }
  return true;
}

export function isDomainBlocked(urlStr, blockedDomains) {
  if (!Array.isArray(blockedDomains) || blockedDomains.length === 0) return false;
  let parsed;
  try {
    parsed = new URL(String(urlStr));
  } catch {
    return false;
  }
  return blockedDomains.some((rule) => matchDomainRule(parsed, rule, { matchLoopback127Range: true }));
}

export function isDomainAllowed(urlStr, allowedDomains) {
  if (!Array.isArray(allowedDomains) || allowedDomains.length === 0) return true;
  let parsed;
  try {
    parsed = new URL(String(urlStr));
  } catch {
    return false;
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return false;
  }
  return allowedDomains.some((rule) => matchDomainRule(parsed, rule, { matchLoopback127Range: false }));
}

export function domainRulesOverlap(ruleA, ruleB) {
  const a = typeof ruleA === "string" ? parseDomainRule(ruleA) : ruleA;
  const b = typeof ruleB === "string" ? parseDomainRule(ruleB) : ruleB;
  if (!a || !b) return false;

  const isLoopbackRangeMatch =
    (b.host === "127.0.0.1" && !b.port && /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(a.host)) ||
    (a.host === "127.0.0.1" && !a.port && /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(b.host));
  const hostOverlap =
    isLoopbackRangeMatch ||
    a.host === b.host ||
    a.host.endsWith(`.${b.host}`) ||
    b.host.endsWith(`.${a.host}`);
  if (!hostOverlap) return false;

  if (a.port && b.port && a.port !== b.port) return false;
  return true;
}

function buildRuleMatcher(rawRules, { matchLoopback127Range = false } = {}) {
  const hostsNoPort = new Set();
  const hostPorts = new Map();
  let hasLoopback127 = false;
  let hasUnspecifiedZero = false;

  for (const raw of rawRules) {
    const parsed = parseDomainRule(raw);
    if (!parsed || !parsed.host) continue;
    if (!parsed.port) {
      hostsNoPort.add(parsed.host);
      if (matchLoopback127Range) {
        if (parsed.host === "127.0.0.1") hasLoopback127 = true;
        if (parsed.host === "0.0.0.0") hasUnspecifiedZero = true;
      }
    } else {
      let ports = hostPorts.get(parsed.host);
      if (!ports) {
        ports = new Set();
        hostPorts.set(parsed.host, ports);
      }
      ports.add(parsed.port);
    }
  }

  return {
    empty: hostsNoPort.size === 0 && hostPorts.size === 0,
    hostsNoPort,
    hostPorts,
    hasLoopback127,
    hasUnspecifiedZero,
  };
}

function matchesCompiledMatcher(urlHost, urlPort, matcher) {
  if (matcher.empty || !urlHost) return false;
  if (matcher.hasLoopback127 && /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(urlHost)) {
    return true;
  }
  if (matcher.hasUnspecifiedZero && urlHost === "::") {
    return true;
  }
  let candidate = urlHost;
  while (candidate) {
    if (matcher.hostsNoPort.has(candidate)) return true;
    const ports = matcher.hostPorts.get(candidate);
    if (ports && ports.has(urlPort)) return true;
    const dot = candidate.indexOf(".");
    if (dot < 0) break;
    candidate = candidate.slice(dot + 1);
  }
  return false;
}

export function compileDomainPolicy(policy = {}) {
  if (policy && policy[COMPILED_SYMBOL]) return policy;
  const blockedDomains = Array.isArray(policy?.blockedDomains) ? policy.blockedDomains : [];
  const allowedDomains = Array.isArray(policy?.allowedDomains) ? policy.allowedDomains : [];
  const strictAllowlist = Boolean(policy?.strictAllowlist);
  return {
    [COMPILED_SYMBOL]: true,
    blockedDomains,
    allowedDomains,
    strictAllowlist,
    allowMatcher: buildRuleMatcher(allowedDomains, { matchLoopback127Range: false }),
    blockMatcher: buildRuleMatcher(blockedDomains, { matchLoopback127Range: true }),
  };
}

/**
 * Precedence:
 * 0) Only http:// and https:// URLs are permitted (never file:, javascript:, data:, chrome:, etc.).
 * 1) Explicit allowlist match ALWAYS overrides blocklist (enables port-exact exceptions like 127.0.0.1:3456).
 * 2) Blocklist match blocks the request.
 * 3) If strictAllowlist is true, anything not in allowedDomains is blocked.
 * 4) Otherwise allowed.
 */
export function evaluateDomainPolicy(urlStr, policy = {}) {
  const compiled = compileDomainPolicy(policy);
  const { strictAllowlist, allowedDomains, allowMatcher, blockMatcher } = compiled;

  let parsed;
  try {
    parsed = new URL(String(urlStr));
  } catch {
    return {
      allowed: false,
      reason: `Error: URL '${urlStr}' is invalid or not allowed by domain policy.`,
    };
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return {
      allowed: false,
      reason: `Error: Only http:// and https:// URLs are allowed by domain policy (got '${parsed.protocol}').`,
    };
  }

  const urlHost = normalizeHost(parsed.hostname);
  if (!urlHost) {
    return {
      allowed: false,
      reason: `Error: URL '${urlStr}' has an empty host and is blocked by domain policy.`,
    };
  }
  const urlPort = getEffectiveUrlPort(parsed);

  if (matchesCompiledMatcher(urlHost, urlPort, allowMatcher)) {
    return { allowed: true };
  }

  if (matchesCompiledMatcher(urlHost, urlPort, blockMatcher)) {
    return {
      allowed: false,
      reason: `Error: URL '${urlStr}' is blocked by blockedDomains policy.`,
    };
  }

  if (isPrivateOrSpecialIp(urlHost, { includeLoopback: false })) {
    return {
      allowed: false,
      reason: `Error: URL '${urlStr}' targets a private, link-local, metadata, or unspecified IP blocked by domain policy.`,
    };
  }

  if (strictAllowlist) {
    return {
      allowed: false,
      reason: `Error: URL '${urlStr}' is not in allowedDomains (${allowedDomains.join(", ") || "empty"}).`,
    };
  }

  return { allowed: true };
}

export function normalizeUrlForPolicy(rawUrl) {
  const s = String(rawUrl || "").trim();
  if (s.startsWith("ws://")) return `http://${s.slice(5)}`;
  if (s.startsWith("wss://")) return `https://${s.slice(6)}`;
  return s;
}
