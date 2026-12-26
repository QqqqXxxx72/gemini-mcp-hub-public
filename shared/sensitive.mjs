// Shared pure-ESM sensitive file & credential path rules (used by both Worker and Node client).

export const SENSITIVE_EXACT_NAMES = new Set([
  ".env",
  ".dev.vars",
  ".npmrc",
  ".netrc",
  ".pypirc",
  "id_rsa",
  "id_dsa",
  "id_ecdsa",
  "id_ed25519",
  "authorized_keys",
  "credentials.json",
  "service-account.json",
  "servers.json",
]);

export const SENSITIVE_ALLOWED_EXAMPLES = new Set([
  ".env.example",
  ".env.sample",
  ".env.template",
  ".dev.vars.example",
  "servers.example.json",
]);

export const SENSITIVE_EXTENSIONS = new Set([".pem", ".key", ".p12", ".pfx", ".jks", ".kdbx", ".keystore"]);
export const SENSITIVE_DIRS = new Set([".ssh", ".gnupg", ".aws", ".gemini-mcp-hub", ".gemini-mcp"]);
const SENSITIVE_GIT_ENTRIES = new Set(["config", "config.worktree", "hooks", "modules", "credentials"]);
const SENSITIVE_SERVER_CONFIG_RE =
  /^(?:servers\.json(?:[.~-].*)|\.servers\.json\..*|#servers\.json#|\.#servers\.json|servers\.(?:bak|backup|old|orig|tmp|temp|local|prod|secret|private)\.json(?:[.~-].*)?)$/;
const SENSITIVE_DOTENV_BACKUP_RE =
  /^(?:\.(?:env|dev\.vars)(?:[~-].*)|\.\.(?:env|dev\.vars)\.(?:swp|swo|tmp|bak))$/;

function normalizeSegment(seg, idx) {
  if (idx === 0 && /^[a-zA-Z]:$/.test(seg)) {
    return seg.toLowerCase();
  }
  const colonIdx = seg.indexOf(":");
  const withoutAds = colonIdx >= 0 ? seg.slice(0, colonIdx) : seg;
  return withoutAds.replace(/[. ]+$/, "").toLowerCase();
}

export function hasWindowsAdsColon(rawPath) {
  const raw = String(rawPath || "").trim();
  if (!raw) return false;
  const segments = raw.split(/[\\/]+/).filter(Boolean);
  return segments.some((seg, idx) => seg.includes(":") && !(idx === 0 && /^[a-zA-Z]:$/.test(seg)));
}

export function isGitPathSegments(rawPath) {
  const raw = String(rawPath || "").trim();
  if (!raw) return false;
  const segments = raw.split(/[\\/]+/).filter(Boolean);
  return segments.some((seg, idx) => normalizeSegment(seg, idx) === ".git");
}

export function isSensitivePathSegments(rawPath) {
  const raw = String(rawPath || "").trim();
  if (!raw) return false;

  const segments = raw.split(/[\\/]+/).filter(Boolean);
  if (!segments.length) return false;
  const normSegs = segments.map((seg, idx) => normalizeSegment(seg, idx));
  if (normSegs.some((seg) => seg && SENSITIVE_DIRS.has(seg))) return true;
  for (let i = 0; i < normSegs.length - 1; i++) {
    if (normSegs[i] === ".git") {
      const next = normSegs[i + 1];
      if (next && (SENSITIVE_GIT_ENTRIES.has(next) || next.startsWith("config.") || next.startsWith("config~"))) {
        return true;
      }
    }
  }

  const base = normSegs[normSegs.length - 1];
  if (!base || SENSITIVE_ALLOWED_EXAMPLES.has(base)) return false;
  if (SENSITIVE_EXACT_NAMES.has(base)) return true;

  if (
    base.startsWith(".env.") ||
    base.startsWith(".dev.vars.") ||
    SENSITIVE_DOTENV_BACKUP_RE.test(base) ||
    SENSITIVE_SERVER_CONFIG_RE.test(base)
  ) {
    return true;
  }
  if (
    (base.startsWith("id_rsa.") ||
      base.startsWith("id_dsa.") ||
      base.startsWith("id_ecdsa.") ||
      base.startsWith("id_ed25519.")) &&
    !base.endsWith(".pub")
  ) {
    return true;
  }

  const dotIdx = base.lastIndexOf(".");
  return dotIdx >= 0 && SENSITIVE_EXTENSIONS.has(base.slice(dotIdx));
}

export function isSensitiveGitArg(arg) {
  const raw = String(arg || "").trim();
  if (!raw || raw.startsWith("-")) return false;
  const colonIdx = raw.indexOf(":");
  if (colonIdx >= 0) {
    return isSensitivePathSegments(raw) || isSensitivePathSegments(raw.slice(colonIdx + 1));
  }
  return isSensitivePathSegments(raw);
}

const SECRET_KEY_SUFFIX_SRC =
  "(?:api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|bearer[_-]?token|session[_-]?token|id[_-]?token|gateway[_-]?token|client[_-]?token|client[_-]?secret|secret[_-]?key|private[_-]?key|app[_-]?secret|webhook[_-]?secret|signing[_-]?secret|master[_-]?key|password|passwd|db[_-]?pwd|api[_-]?token|auth[_-]?key|passphrase|secret|token)";
const STRONG_SECRET_KEY_RE =
  /(?:api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|bearer[_-]?token|session[_-]?token|id[_-]?token|gateway[_-]?token|client[_-]?token|client[_-]?secret|secret[_-]?key|private[_-]?key|app[_-]?secret|webhook[_-]?secret|signing[_-]?secret|master[_-]?key|password|passwd|db[_-]?pwd|api[_-]?token|auth[_-]?key|passphrase)$/i;
const SENSITIVE_KEY_NAME_RE = new RegExp(
  `^(?:(?:[A-Za-z0-9][A-Za-z0-9_.-]{0,63}[_.-])?${SECRET_KEY_SUFFIX_SRC}|authorization|cookie|set-cookie)$`,
  "i"
);
const SAFE_SECRET_REF_RE =
  /^(?:\[REDACTED(?:_[A-Za-z0-9_]+)?\]|\$[A-Za-z_][A-Za-z0-9_]*|\$\{[^}\r\n]+\}|\$env:[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%|process\.env\.[A-Za-z_][A-Za-z0-9_]*|env\.[A-Za-z_][A-Za-z0-9_]*|os\.getenv\([^)\r\n]*\)|os\.environ\[[^\]\r\n]*\]|secrets\.[A-Za-z0-9_.-]+|(?:vault|secret):\/\/[^\s]+|<[^>\r\n]+>|true|false|null|undefined)$/i;

const REDACT_PEM_RE = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g;
const REDACT_AUTH_HDR_RE = /(\bAuthorization\s*:\s*(?:Bearer|Basic)\s+)(?:(\[REDACTED(?:_[A-Za-z0-9_]+)?\]|\$\{[^}\r\n]+\}|os\.environ\[[^\]\r\n]*\])|"([^"\r\n]+)"|'([^'\r\n]+)'|([^\s\r\n"',;)]+))/gi;
const REDACT_COOKIE_HDR_RE = /(\b(?:Set-Cookie|Cookie)\s*:\s*)([^\r\n]+)/gi;
const REDACT_PREFIX_TOKEN_RE =
  /\b(?:sk-(?:proj|ant)-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9_-]{20,}|ctx7sk-[A-Za-z0-9_-]{12,}|AIza[0-9A-Za-z_-]{30,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|gmcp_(?:at|rt)_[A-Za-z0-9._-]{16,})\b/g;
const REDACT_URL_CREDS_RE = /\b([a-z][a-z0-9+.-]*:\/\/)([^/\s:@?#]+):([^/\s@?#]+)@/gi;
const REDACT_ASSIGN_SECRET_RE = new RegExp(
  `((?:^|[\\s,{([;&|?/])["']?((?:--)?(?:[A-Za-z0-9][A-Za-z0-9_.-]{0,63}[_.-])?${SECRET_KEY_SUFFIX_SRC})["']?\\s*[:=]\\s*)(?:(\\[REDACTED(?:_[A-Za-z0-9_]+)?\\]|\\$\\{[^}\\r\\n]+\\}|os\\.environ\\[[^\\]\\r\\n]*\\])|"([^"\\r\\n]+)"|'([^'\\r\\n]+)'|([^\\s"',;)\\]}&]+))`,
  "gi"
);

export function isSafeSecretReference(value) {
  const s = String(value ?? "").trim();
  if (!s) return true;
  return SAFE_SECRET_REF_RE.test(s);
}

export function isSensitiveCredentialKey(key) {
  const k = String(key ?? "").trim().replace(/^--+/, "");
  if (!k) return false;
  return SENSITIVE_KEY_NAME_RE.test(k);
}

export function redactSensitiveText(input) {
  if (input === null || input === undefined) return "";
  const raw = String(input);
  if (!raw) return raw;
  return raw
    .replace(REDACT_PEM_RE, "[REDACTED_PRIVATE_KEY]")
    .replace(REDACT_AUTH_HDR_RE, (full, prefix, alreadyRed, dq, sq, bare) => {
      if (alreadyRed !== undefined) return full;
      const val = dq ?? sq ?? bare ?? "";
      if (isSafeSecretReference(val)) return full;
      if (dq !== undefined) return `${prefix}"[REDACTED]"`;
      if (sq !== undefined) return `${prefix}'[REDACTED]'`;
      return `${prefix}[REDACTED]`;
    })
    .replace(REDACT_COOKIE_HDR_RE, (full, prefix, val) => {
      if (isSafeSecretReference(val)) return full;
      return `${prefix}[REDACTED]`;
    })
    .replace(REDACT_PREFIX_TOKEN_RE, "[REDACTED]")
    .replace(REDACT_URL_CREDS_RE, (full, scheme, user, pass) => {
      if (isSafeSecretReference(pass)) return full;
      return `${scheme}${user}:[REDACTED]@`;
    })
    .replace(REDACT_ASSIGN_SECRET_RE, (full, prefix, keyName, alreadyRed, dq, sq, bare) => {
      if (alreadyRed !== undefined) return full;
      const val = dq ?? sq ?? bare ?? "";
      if (isSafeSecretReference(val)) return full;
      const minLen = STRONG_SECRET_KEY_RE.test(String(keyName || "").replace(/^--+/, "")) ? 4 : 6;
      if (val.length < minLen) return full;
      if (dq !== undefined) return `${prefix}"[REDACTED]"`;
      if (sq !== undefined) return `${prefix}'[REDACTED]'`;
      return `${prefix}[REDACTED]`;
    });
}

export function containsSensitiveCredential(input) {
  if (input === null || input === undefined) return false;
  const raw = String(input);
  if (!raw) return false;
  return redactSensitiveText(raw) !== raw;
}

export const REDACTED_PLACEHOLDER_RE = /\[REDACTED(?:_[A-Z0-9_]+)?\]/g;

export function countRedactedPlaceholders(input) {
  const s = String(input ?? "");
  if (!s) return 0;
  REDACTED_PLACEHOLDER_RE.lastIndex = 0;
  let count = 0;
  while (REDACTED_PLACEHOLDER_RE.exec(s)) count++;
  return count;
}

export function hasNewRedactedPlaceholders(prevText, nextText) {
  return countRedactedPlaceholders(nextText) > countRedactedPlaceholders(prevText);
}

export function assertNoNewRedactedPlaceholders(prevText, nextText, targetLabel = "") {
  if (hasNewRedactedPlaceholders(prevText, nextText)) {
    const suffix = targetLabel ? ` 到 '${targetLabel}'` : "";
    throw new Error(`拒绝写入：检测到新引入脱敏占位符 ([REDACTED])${suffix}，请勿将脱敏后的读取结果直接写回文件。`);
  }
}

export function stripUrlQueryForDisplay(rawUrl) {
  const s = String(rawUrl || "").trim();
  if (!s) return "";
  try {
    const u = new URL(s);
    if (u.protocol !== "http:" && u.protocol !== "https:") return `${u.protocol}//[redacted]`;
    return `${u.origin}${u.pathname}`;
  } catch {
    return redactSensitiveText(s).slice(0, 200);
  }
}
