// Release hygiene & privacy gate for open-source publication.
// Default mode validates the Git index (`git ls-files -s -z` + staged blobs via `git cat-file --batch`),
// reusing shared/sensitive.mjs so forbidden paths, credentials, and private addresses fail closed
// without printing matched sensitive values.

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  SENSITIVE_ALLOWED_EXAMPLES,
  SENSITIVE_DIRS,
  hasWindowsAdsColon,
  isGitPathSegments,
  isSafeSecretReference,
  isSensitiveCredentialKey,
  isSensitivePathSegments,
  redactSensitiveText,
} from "../shared/sensitive.mjs";

const ROOT = path.resolve(import.meta.dirname, "..");

const FORBIDDEN_DIRS = new Set([
  ...SENSITIVE_DIRS,
  "node_modules",
  ".wrangler",
  "workspace",
  ".playwright-mcp",
  ".cache",
  "coverage",
  "dist",
  "build",
  "out",
  "tmp",
  ".tmp",
  "logs",
  ".vscode",
  ".idea",
  ".chrome-debug",
  "pw-profile",
  "browser-profile",
  "chrome-profile",
  "user-data",
  "user-data-dir",
  ".terraform",
  ".kube",
]);

const FORBIDDEN_DIR_RE =
  /(?:-profile$|\.profile$|^user[-_]?data(?:[-_]?dir)?$|^(?:browser|chrome|chromium|firefox|edge|playwright)[-_](?:data|profile)$|^\.chrome|^cookies?$)/i;

const FORBIDDEN_EXTENSIONS = new Set([
  ".ppk",
  ".ovpn",
  ".kdb",
  ".keytab",
  ".p8",
  ".pkcs12",
  ".pkcs8",
  ".age",
  ".gpg",
  ".log",
  ".har",
  ".pid",
  ".dump",
  ".pcap",
  ".pcapng",
  ".db",
  ".sqlite",
  ".sqlite3",
  ".mdb",
  ".accdb",
  ".duckdb",
  ".rdb",
  ".leveldb",
  ".bak",
  ".backup",
  ".old",
  ".orig",
  ".tmp",
  ".temp",
  ".swp",
  ".swo",
  ".rej",
  ".tfstate",
  ".zip",
  ".7z",
  ".tar",
  ".tgz",
  ".gz",
  ".rar",
  ".exe",
  ".dll",
  ".node",
  ".so",
  ".dylib",
  ".tsbuildinfo",
]);

const FORBIDDEN_BASENAME_RE = new RegExp(
  [
    String.raw`~$`,
    String.raw`^\.#`,
    String.raw`^#.*#$`,
    String.raw`^(?:\.ds_store|thumbs\.db|desktop\.ini)$`,
    String.raw`^(?:\.envrc|\.htpasswd|\.pgpass|\.my\.cnf|\.git-credentials|\.eslintcache)$`,
    String.raw`^(?:npm|yarn|pnpm)-debug\.log`,
    String.raw`\.log(?:\.[0-9a-z_-]+)?$`,
    String.raw`\.(?:bak|backup|old|orig|tmp|temp|swp|swo|rej)(?:\.[^/]+)?$`,
    String.raw`\.(?:db|sqlite|sqlite3)(?:-(?:wal|shm|journal)|\.bak.*)?$`,
    String.raw`\.duckdb\.wal$`,
    String.raw`\.tfstate\..+$`,
    String.raw`^(?:credentials|service-account|secrets|tokens)(?:\.[^/]+)?\.json$`,
    String.raw`\.local\.(?:json|jsonc|toml|yaml|yml)$`,
    String.raw`^wrangler\.local\.`,
    String.raw`^storage-state.*\.json$`,
    String.raw`^cookies\.(?:json|txt|sqlite.*)$`,
    String.raw`^id_xmss(?:\.(?!pub$).+)?$`,
  ].join("|"),
  "i"
);

const TEXT_EXTENSIONS = new Set([
  ".mjs",
  ".js",
  ".cjs",
  ".ts",
  ".tsx",
  ".jsx",
  ".json",
  ".jsonc",
  ".md",
  ".html",
  ".htm",
  ".css",
  ".ps1",
  ".cmd",
  ".bat",
  ".sh",
  ".cs",
  ".yml",
  ".yaml",
  ".toml",
  ".txt",
  ".example",
  ".sample",
  ".template",
]);

const DOTENV_EXAMPLE_NAMES = new Set([
  ".env.example",
  ".env.sample",
  ".env.template",
  ".dev.vars.example",
]);

const PRIVATE_KEY_HEADER_RE =
  /\x2d{5}BEGIN [A-Z0-9 ]*(?:PRIVATE KEY|PGP PRIVATE KEY BLOCK)\x2d{5}|PuTTY-User-Key-File-\d+:/i;

const EXTRA_TOKEN_RE =
  /\b(?:cfut_[A-Za-z0-9._-]{16,}|cfoa_[A-Za-z0-9._-]{16,}|v1\.0-[A-Za-z0-9._-]{16,}|glpat-[A-Za-z0-9_-]{20,}|npm_[A-Za-z0-9]{36}|pypi-[A-Za-z0-9_-]{20,}|hf_[A-Za-z0-9]{20,}|ASIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{12,}\.eyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,})\b/g;

const KNOWN_PREFIX_TOKEN_RE =
  /\b(?:sk-(?:proj|ant)-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9_-]{20,}|ctx7sk-[A-Za-z0-9_-]{12,}|AIza[0-9A-Za-z_-]{30,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|gmcp_(?:at|rt)_[A-Za-z0-9._-]{16,})\b/g;

const WEBHOOK_RE =
  /https:\/\/(?:hooks\.slack\.com\/services\/[A-Za-z0-9/_-]+|discord(?:app)?\.com\/api\/webhooks\/\d+\/[A-Za-z0-9_-]{20,})/gi;

const URL_CRED_RE = /\b[a-z][a-z0-9+.-]*:\/\/([^/\s:@?#]+):([^/\s@?#]+)@([^/\s:?#'"`\\]+)/gi;

const AUTH_HEADER_RE =
  /\bAuthorization\s*:\s*(?:Bearer|Basic)\s+(?:"([^"\r\n]+)"|'([^'\r\n]+)'|`([^`\r\n]+)`|([^\s\r\n"',;)`]+))/gi;

const LITERAL_ASSIGN_RE =
  /(?:^|[\s,{])["']?([A-Za-z][A-Za-z0-9_.-]{1,63})["']?\s*[:=]\s*(?:"([^"\r\n]{8,})"|'([^'\r\n]{8,})')/g;

const IPV4_PRIV_RE =
  /\b((?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01])|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])|169\.254)\.\d{1,3}\.\d{1,3})(?:\/(\d{1,2}))?\b/g;

const IPV6_PRIV_RE =
  /(?<![0-9a-f:])((?:fc|fd)[0-9a-f]{2}:[0-9a-f:]*|fe[89ab][0-9a-f]:[0-9a-f:]*)(?:\/(\d{1,3}))?/gi;

const PRIVATE_HOST_RE =
  /(?:^|[\s"'`(@/:])([a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*\.(?:ts\.net|local|internal|home\.arpa|lan|trycloudflare\.com|ngrok(?:-free)?\.(?:app|io|dev)|workers\.dev))(?=$|[\s"'`):;/?#,])/gi;

const USER_HOME_PATH_RE =
  /(?:[A-Za-z]:\\{1,2}Users\\{1,2}([^\\/:*?"<>|\s'"`]+)(\\{1,2}[^'"`\s]*)?|[A-Za-z]:\/Users\/([^/\s'"`]+)(\/[^'"`\s]*)?|\/(?:Users|home)\/([^/\s'"`]+)(\/[^'"`\s]*)?)/gi;

const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b/g;

const PLACEHOLDER_VALUE_RE =
  /^(?:change[-_]?me|replace[-_]?me|your[-_]|example[-_]|placeholder|redacted|dummy|fake|sample|masked|todo|none|empty|null|undefined|x{3,}|\*{3,}|\.{3,}|[a-z0-9_-]{1,10}\.\.\.$)/i;

// Only exact, reviewed synthetic test values are exempt. Never print the matched value.
const TEST_FIXTURES = new Set([
  // test/approval-integrity.test.mjs
  "2b45dec9eaaa82d5015db385", "abc6534bea67d07ead7e81d6", "3081c799a9902217cec0c29b", "c462113183e47da67781ab52", "c6c8cf82fa03f9cc92b062ca", "de7ec2dc2c00df7f139d78c2",
  // test/automation-metrics.test.mjs
  "8f855b7b989962c8fb2dca48",
  // test/automation-stop.test.mjs
  "04f61359018743b3d46d57ff",
  // test/batch2-hardening-perf.test.mjs
  "2299089baac943aa50086635", "d0ab10ffaa963945079c9f9d", "94ef11c05501c8117ead8adf",
  // test/e2e.test.mjs
  "2dd22508b8aeb01ba76e2100", "82be8a4d9cdebab78235e6d0", "27696a867a9218077526f197", "1a5f1aad95aa420885df955c", "dcde5bb4aec6d15e5a6b27fd", "61556e4c0c4e9317e58cecb6",
  // test/edit-preflight-config.test.mjs
  "2070d553f886feadef8ff33b",
  // test/edit-preflight.test.mjs
  "6875a7d1f1e70aa4832212ce",
  // test/ego-browser.test.mjs
  "666e2d4c3b0925ba04cac21c", "80eae81ea5616154add80f59",
  // test/features-diag-search-context.test.mjs
  "ea0e5a24f621508c5caa83ed", "0809d785e3a85b5105d24391", "076f71a6c4798ce78673bda9", "81fddec98cc941295c8d7346", "4175de014072eb01ddca4d17", "5e9b3354429caa1301e6c1ef", "fac1a104e87576a4fb745f72",
  // test/local-authority.test.mjs
  "71508109f38f4dde92f91112",
  // test/maintenance.test.mjs
  "e87eb990bce37a53fd95ada5", "d905a966c946fe28d5e1bc4c",
  // test/native-read-command.test.mjs
  "72a07fb2b04c39bb4f7e63ad",
  // test/p1-safety.test.mjs
  "3a49deae34e72ce791151055", "490986b02e4c8a191e8dfd66",
  // test/project-inspect.test.mjs
  "c20fabd390f1d5501f76e85d", "97f975369a4ab212bb95874a",
  // test/project-npm.test.mjs
  "a9791565e59bd835e530d93c", "e32044cc2058173dc9b95dfc", "f2caa7a02039a34184ad213c",
  // test/project-task-scope.test.mjs
  "1a322c5e1061e6c25c4cd8b8", "62861eab17decfa2a8634ab5",
  // test/project-task-worker.test.mjs
  "f1248444670f7edb1261cb37",
  // test/project-test-scope.test.mjs
  "3bbed7b91609f3de3bf5adfc",
  // test/s12-s14-lightweight.test.mjs
  "faaa7b43e631a9e9a3242da8",
  // test/windows-syntax-integration.test.mjs
  "b27e125af7409366e0d32e0a",
  // test/worker-budget.test.mjs
  "892c2abfe0868c2d6f882942",
]);

const EXAMPLE_HOST_RE =
  /^(?:example\.(?:com|org|net|test|invalid)|.+\.example\.(?:com|org|net|test|invalid)|.+\.example|.+\.test|.+\.invalid)$/i;

const PLACEHOLDER_WORKERS_HOST_RE = /^(?:xxx|example|your[-_a-z0-9]*|placeholder)\.workers\.dev$/i;

const DOC_CIDR_BASES = new Set([
  "10.0.0.0/8",
  "172.16.0.0/12",
  "192.168.0.0/16",
  "100.64.0.0/10",
  "169.254.0.0/16",
  "fc00::/7",
  "fe80::/10",
]);

const SYNTH_DB_HOST = ["db", "internal"].join(".");

const SYNTH_TEST_IPS = new Set([
  ["10", "0", "0", "1"].join("."),
  ["10", "0", "0", "5"].join("."),
  ["172", "16", "0", "1"].join("."),
  ["172", "31", "255", "254"].join("."),
  ["192", "168", "0", "1"].join("."),
  ["192", "168", "1", "1"].join("."),
  ["192", "168", "1", "5"].join("."),
  ["192", "168", "50", "10"].join("."),
  ["100", "64", "0", "1"].join("."),
  ["100", "127", "255", "254"].join("."),
  ["169", "254", "169", "254"].join("."),
  ["169", "254", "170", "2"].join("."),
  ["fc00", "", "1"].join(":"),
  ["fd12", "3456", "", "1"].join(":"),
  ["fe80", "", "1"].join(":"),
  ["febf", "", "1"].join(":"),
]);

const GENERIC_USERNAMES = new Set([
  "alice",
  "bob",
  "user",
  "username",
  "you",
  "your-user",
  "yourname",
  "me",
  "dev",
  "test",
  "example",
  "demo",
  "public",
  "default",
]);

function safePathLabel(rawPath) {
  const cleaned = String(rawPath ?? "").replace(/[\u0000-\u001f\u007f]/g, "?");
  return redactSensitiveText(cleaned);
}

function shannonEntropy(str) {
  if (!str) return 0;
  const counts = new Map();
  for (const ch of str) counts.set(ch, (counts.get(ch) || 0) + 1);
  let entropy = 0;
  for (const c of counts.values()) {
    const p = c / str.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function isSyntheticTestFile(relPath) {
  return relPath.startsWith("test/");
}

function isPlaceholderSecretValue(val) {
  const s = String(val ?? "").trim();
  if (!s) return true;
  if (isSafeSecretReference(s)) return true;
  if (PLACEHOLDER_VALUE_RE.test(s)) return true;
  if (/^(.)\1{4,}$/.test(s)) return true;
  return false;
}

function isSyntheticFixtureToken(relPath, token) {
  if (!isSyntheticTestFile(relPath)) return false;
  return TEST_FIXTURES.has(createHash("sha256").update(token).digest("hex").slice(0, 24));
}

function isLikelyRandomSecret(val) {
  const s = String(val ?? "").trim();
  if (s.length < 16 || /\s/.test(s)) return false;
  if (isPlaceholderSecretValue(s)) return false;
  if (/^[a-z-]+$/i.test(s) && s.includes("-")) return false;
  const hasLower = /[a-z]/.test(s);
  const hasUpper = /[A-Z]/.test(s);
  const hasDigit = /\d/.test(s);
  const classes = (hasLower ? 1 : 0) + (hasUpper ? 1 : 0) + (hasDigit ? 1 : 0);
  if (/^[0-9a-f]{32,}$/i.test(s)) return true;
  return classes >= 2 && shannonEntropy(s) >= 3.3;
}

function isExampleOrDocHost(host) {
  const h = String(host ?? "").toLowerCase().replace(/\.$/, "");
  return EXAMPLE_HOST_RE.test(h) || PLACEHOLDER_WORKERS_HOST_RE.test(h);
}

function isFilenameFalseHost(line, matchEndIndex, host) {
  const h = host.toLowerCase();
  if (h === "servers.local" || h === "env.local" || h === "dev.vars.local") return true;
  const after = line.slice(matchEndIndex);
  if (/^\.(?:json|jsonc|toml|ya?ml|env|vars|bak|old|orig|tmp|temp|mjs|js|ts|css|html)\b/i.test(after)) {
    return true;
  }
  return false;
}

function isGenericUserSegment(seg, hasTrailingPart) {
  const s = String(seg ?? "").trim();
  if (!s) return true;
  const lower = s.toLowerCase();
  if (GENERIC_USERNAMES.has(lower)) return true;
  if (/^(?:<[^>]+>|\$\{[^}]+\}|%[^%]+%|\.\.\.|\[[^\]]+\])$/.test(s)) return true;
  if (!hasTrailingPart && /\.[a-z0-9]{1,8}$/i.test(s)) return true;
  return false;
}

export function checkReleasePath(rawPath, { mode = "100644", stage = "0" } = {}) {
  const findings = [];
  const label = safePathLabel(rawPath);
  const push = (rule, reason) => findings.push({ rule, path: label, line: 0, reason });

  if (typeof rawPath !== "string" || !rawPath) {
    push("path-invalid", "Empty repository path.");
    return findings;
  }
  if (/[\u0000-\u001f\u007f]/.test(rawPath)) {
    push("path-invalid", "Path contains control characters.");
    return findings;
  }
  if (stage !== "0") {
    push("git-conflict", "Unmerged index stage detected.");
  }
  if (mode === "120000") {
    push("git-symlink", "Symbolic link entry is forbidden in release index.");
  } else if (mode === "160000") {
    push("git-submodule", "Submodule/gitlink entry is forbidden in release index.");
  }
  if (rawPath.includes("\\")) {
    push("path-separator", "Backslash separator is forbidden in repository path.");
  }
  if (rawPath.startsWith("/") || /^[A-Za-z]:/.test(rawPath)) {
    push("path-absolute", "Absolute path is forbidden in repository index.");
  }
  if (hasWindowsAdsColon(rawPath)) {
    push("path-ads", "Windows alternate data stream colon is forbidden.");
  }
  if (isGitPathSegments(rawPath)) {
    push("path-git", "Repository metadata (.git) path is forbidden.");
  }

  const segments = rawPath.split("/");
  if (segments.some((s) => !s || s === "." || s === ".." || /[. ]$/.test(s))) {
    push("path-traversal", "Non-canonical or traversal path segment is forbidden.");
    return findings;
  }

  const lowerSegs = segments.map((s) => s.toLowerCase());
  const dirSegs = lowerSegs.slice(0, -1);
  const base = lowerSegs[lowerSegs.length - 1];

  if (lowerSegs[0] === "project" && lowerSegs[1] === "_scratch") {
    push("path-scratch", "Scratch directory content is forbidden in release index.");
  }
  if (dirSegs.some((s) => FORBIDDEN_DIRS.has(s) || FORBIDDEN_DIR_RE.test(s))) {
    push("path-forbidden-dir", "Cache, log, profile, IDE, or sensitive directory is forbidden.");
  }
  if (dirSegs.includes(".docker") && base === "config.json") {
    push("path-sensitive", "Docker credential config is forbidden.");
  }
  if (/^auth\.json(?:[.-]|$)/.test(base) ||
      ((segments.length === 1 || lowerSegs[0] === "client") && /^config(?:\.[^/]+)?\.json(?:[.-]|$)/.test(base))) {
    push("path-local-config", "Client runtime config is forbidden in release index.");
  }

  if (isSensitivePathSegments(rawPath)) {
    push("path-sensitive", "Sensitive path matched shared/sensitive.mjs rules.");
    return findings;
  }

  if (SENSITIVE_ALLOWED_EXAMPLES.has(base)) {
    return findings;
  }
  if (/\.tfvars\.example$/.test(base)) {
    return findings;
  }

  if (FORBIDDEN_BASENAME_RE.test(base)) {
    push("path-forbidden-name", "Config, backup, temp, log, database, or OS metadata file is forbidden.");
    return findings;
  }

  const dotIdx = base.lastIndexOf(".");
  if (dotIdx >= 0 && FORBIDDEN_EXTENSIONS.has(base.slice(dotIdx))) {
    push("path-forbidden-ext", "Forbidden key, backup, log, database, archive, or binary extension.");
  }

  return findings;
}

export function checkReleaseContent(relPath, contentInput) {
  const findings = [];
  const label = safePathLabel(relPath);
  const push = (rule, line, reason) => findings.push({ rule, path: label, line, reason });

  const buf = Buffer.isBuffer(contentInput) ? contentInput : Buffer.from(String(contentInput ?? ""), "utf-8");
  const lowerPath = String(relPath ?? "").toLowerCase();
  const base = path.posix.basename(lowerPath);
  const dotIdx = base.lastIndexOf(".");
  const ext = dotIdx >= 0 ? base.slice(dotIdx) : "";

  if (TEXT_EXTENSIONS.has(ext) && buf.subarray(0, 8192).includes(0)) {
    push("binary-in-text", 0, "Text-extension file contains NUL bytes.");
    return findings;
  }

  const text = buf.toString("utf-8");
  const isDotenvExample = DOTENV_EXAMPLE_NAMES.has(base);
  const isLockfile = base === "package-lock.json";
  const isTestFile = isSyntheticTestFile(lowerPath);

  if (PRIVATE_KEY_HEADER_RE.test(text)) {
    const idx = text.search(PRIVATE_KEY_HEADER_RE);
    const lineNo = text.slice(0, idx).split(/\r?\n/).length;
    push("private-key", lineNo, "Private key header detected.");
  }

  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const lineNo = i + 1;

    // 1. High-confidence provider/JWT/webhook tokens
    EXTRA_TOKEN_RE.lastIndex = 0;
    let m;
    while ((m = EXTRA_TOKEN_RE.exec(line)) !== null) {
      if (!isSyntheticFixtureToken(lowerPath, m[0])) {
        push("secret-token", lineNo, "Provider token or JWT detected (value redacted).");
      }
    }

    KNOWN_PREFIX_TOKEN_RE.lastIndex = 0;
    while ((m = KNOWN_PREFIX_TOKEN_RE.exec(line)) !== null) {
      if (redactSensitiveText(m[0]) !== m[0] && !isSyntheticFixtureToken(lowerPath, m[0])) {
        push("secret-token", lineNo, "API/access token prefix detected (value redacted).");
      }
    }

    WEBHOOK_RE.lastIndex = 0;
    while ((m = WEBHOOK_RE.exec(line)) !== null) {
      if (!isSyntheticFixtureToken(lowerPath, m[0])) {
        push("secret-webhook", lineNo, "Secret webhook URL detected (value redacted).");
      }
    }

    // 2. Embedded URL credentials (skips safe refs via shared/sensitive.mjs)
    const urlCredSpans = [];
    URL_CRED_RE.lastIndex = 0;
    while ((m = URL_CRED_RE.exec(line)) !== null) {
      const full = m[0];
      const pass = m[2];
      const host = m[3];
      urlCredSpans.push([m.index, m.index + full.length]);
      if (isSafeSecretReference(pass)) continue;
      if (redactSensitiveText(full) === full) continue;
      if (isTestFile && (isExampleOrDocHost(host) || host.toLowerCase() === SYNTH_DB_HOST)) continue;
      push("url-credentials", lineNo, "URL with embedded credentials detected (value redacted).");
    }

    // 3. Dotenv example assignments
    if (isDotenvExample) {
      const trimmed = line.trim();
      if (trimmed && !trimmed.startsWith("#")) {
        const eq = trimmed.indexOf("=");
        if (eq > 0) {
          const k = trimmed.slice(0, eq).trim();
          const v = trimmed.slice(eq + 1).trim().replace(/^["']|["']$/g, "");
          if (isSensitiveCredentialKey(k) && !isPlaceholderSecretValue(v)) {
            push("example-real-secret", lineNo, "Example env file contains a non-placeholder secret value.");
          }
        }
      }
    } else if (!isLockfile) {
      // 4. Hardcoded headers, credential literals and unquoted deployment variables.
      AUTH_HEADER_RE.lastIndex = 0;
      while ((m = AUTH_HEADER_RE.exec(line)) !== null) {
        const val = m[1] ?? m[2] ?? m[3] ?? m[4] ?? "";
        if (val.length >= 8 && !isPlaceholderSecretValue(val) && !isSyntheticFixtureToken(lowerPath, val) && redactSensitiveText(m[0]) !== m[0]) {
          push("auth-header-secret", lineNo, "Hardcoded Authorization header value detected (redacted).");
        }
      }

      LITERAL_ASSIGN_RE.lastIndex = 0;
      while ((m = LITERAL_ASSIGN_RE.exec(line)) !== null) {
        const key = m[1];
        const val = m[2] ?? m[3] ?? "";
        if ((isSensitiveCredentialKey(key) || /^(?:deviceSecret|adminPassword|sessionSecret)$/i.test(key)) &&
            isLikelyRandomSecret(val) && !isSyntheticFixtureToken(lowerPath, val)) {
          push("secret-assignment", lineNo, "Possible hardcoded secret literal detected (value redacted).");
        }
      }
      const bare = line.match(/^\s*(?:export\s+)?(?:CLIENT_TOKEN|ADMIN_PASSWORD|SESSION_SECRET|GATEWAY_TOKEN|DEVICE_SECRET)\s*=\s*([^\s"'$]+)\s*(?:#.*)?$/i);
      if (bare && !isPlaceholderSecretValue(bare[1])) push("secret-assignment", lineNo, "Literal deployment credential.");
    }

    // 5. Private / internal / tunnel addresses
    IPV4_PRIV_RE.lastIndex = 0;
    while ((m = IPV4_PRIV_RE.exec(line)) !== null) {
      const ip = m[1];
      const cidr = m[2] !== undefined ? `${ip}/${m[2]}` : "";
      if (cidr && DOC_CIDR_BASES.has(cidr)) continue;
      if (isTestFile && SYNTH_TEST_IPS.has(ip)) continue;
      push("private-address", lineNo, "Private/CGNAT/metadata IPv4 address detected (redacted).");
    }

    IPV6_PRIV_RE.lastIndex = 0;
    while ((m = IPV6_PRIV_RE.exec(line)) !== null) {
      const ip = m[1].toLowerCase();
      const cidr = m[2] !== undefined ? `${ip}/${m[2]}` : "";
      if (cidr && DOC_CIDR_BASES.has(cidr)) continue;
      if (isTestFile && SYNTH_TEST_IPS.has(ip)) continue;
      push("private-address", lineNo, "Private/link-local IPv6 address detected (redacted).");
    }

    PRIVATE_HOST_RE.lastIndex = 0;
    while ((m = PRIVATE_HOST_RE.exec(line)) !== null) {
      const host = m[1].toLowerCase();
      const endIdx = m.index + m[0].length;
      if (PLACEHOLDER_WORKERS_HOST_RE.test(host)) continue;
      if (isFilenameFalseHost(line, endIdx, host)) continue;
      if (isTestFile && host === SYNTH_DB_HOST) continue;
      push("private-address", lineNo, "Private/internal/tunnel hostname detected (redacted).");
    }

    // 6. Personal user home paths
    USER_HOME_PATH_RE.lastIndex = 0;
    while ((m = USER_HOME_PATH_RE.exec(line)) !== null) {
      const userSeg = m[1] ?? m[3] ?? m[5] ?? "";
      const tail = m[2] ?? m[4] ?? m[6] ?? "";
      if (isGenericUserSegment(userSeg, Boolean(tail))) continue;
      if (isTestFile && !tail && userSeg.toLowerCase() === "u") continue;
      push("user-home-path", lineNo, "Personal user home directory path detected (redacted).");
    }

    // 7. Personal / non-example email addresses (skip matches inside URL credentials)
    EMAIL_RE.lastIndex = 0;
    while ((m = EMAIL_RE.exec(line)) !== null) {
      const idx = m.index;
      if (urlCredSpans.some(([s, e]) => idx >= s && idx < e)) continue;
      const domain = m[1].toLowerCase();
      if (isExampleOrDocHost(domain)) continue;
      push("personal-email", lineNo, "Non-example email address detected (redacted).");
    }
  }

  return findings;
}

function readGitIndexEntries(rootDir) {
  const res = spawnSync("git", ["ls-files", "-s", "-z"], {
    cwd: rootDir,
    encoding: "buffer",
    maxBuffer: 32 * 1024 * 1024,
    windowsHide: true,
  });
  if (res.status !== 0) {
    throw new Error(`git ls-files -s -z failed (exit ${res.status}).`);
  }
  const raw = res.stdout.toString("utf-8");
  if (!raw) return [];
  const entries = [];
  for (const rec of raw.split("\0")) {
    if (!rec) continue;
    const tabIdx = rec.indexOf("\t");
    if (tabIdx < 0) throw new Error("Malformed git ls-files -s -z entry.");
    const meta = rec.slice(0, tabIdx).trim().split(/\s+/);
    const relPath = rec.slice(tabIdx + 1);
    if (meta.length !== 3) throw new Error("Malformed git ls-files metadata.");
    const [mode, oid, stage] = meta;
    entries.push({ mode, oid, stage, path: relPath });
  }
  return entries;
}

function readGitBlobsBatch(rootDir, oids) {
  const uniqueOids = [...new Set(oids.filter((id) => /^[0-9a-f]{40,64}$/i.test(id)))];
  const map = new Map();
  if (!uniqueOids.length) return map;
  const res = spawnSync("git", ["cat-file", "--batch"], {
    cwd: rootDir,
    input: Buffer.from(uniqueOids.join("\n") + "\n", "utf-8"),
    maxBuffer: 128 * 1024 * 1024,
    windowsHide: true,
  });
  if (res.status !== 0) {
    throw new Error(`git cat-file --batch failed (exit ${res.status}).`);
  }
  const buf = res.stdout;
  let offset = 0;
  for (const expectedOid of uniqueOids) {
    const nlIdx = buf.indexOf(0x0a, offset);
    if (nlIdx < 0) throw new Error("Truncated git cat-file --batch header.");
    const header = buf.subarray(offset, nlIdx).toString("utf-8");
    const parts = header.split(" ");
    if (parts.length < 3 || parts[1] !== "blob") {
      throw new Error("Unexpected non-blob object in git index.");
    }
    const size = Number.parseInt(parts[2], 10);
    if (!Number.isSafeInteger(size) || size < 0) {
      throw new Error("Invalid blob size from git cat-file --batch.");
    }
    const start = nlIdx + 1;
    const end = start + size;
    if (end > buf.length) throw new Error("Truncated git cat-file --batch payload.");
    map.set(expectedOid, buf.subarray(start, end));
    offset = end + 1;
  }
  return map;
}

export function scanEntries(entries, readContent) {
  const findings = [];
  if (!entries.length) {
    findings.push({
      rule: "empty-index",
      path: ".",
      line: 0,
      reason: "Git index is empty (git ls-files returned 0 entries).",
    });
    return findings;
  }
  for (const entry of entries) {
    const pathFindings = checkReleasePath(entry.path, { mode: entry.mode, stage: entry.stage });
    findings.push(...pathFindings);
    if (entry.mode === "120000" || entry.mode === "160000" || entry.stage !== "0") continue;
    if (pathFindings.some((f) => f.rule === "path-invalid" || f.rule === "path-traversal")) continue;
    const content = readContent(entry);
    if (content !== null && content !== undefined) {
      findings.push(...checkReleaseContent(entry.path, content));
    }
  }
  return findings;
}

function scanWorkingTree(rootDir) {
  const res = spawnSync("git", ["ls-files", "--cached", "--others", "--exclude-standard", "-z"], {
    cwd: rootDir,
    encoding: "buffer",
    maxBuffer: 32 * 1024 * 1024,
    windowsHide: true,
  });
  if (res.status !== 0) {
    throw new Error(`git ls-files working-tree scan failed (exit ${res.status}).`);
  }
  const unique = [...new Set(res.stdout.toString("utf-8").split("\0").filter(Boolean))].sort();
  const entries = unique.map((relPath) => {
    const full = path.join(rootDir, relPath);
    const st = fs.lstatSync(full, { throwIfNoEntry: false });
    if (!st) return null;
    return {
      mode: st.isSymbolicLink() ? "120000" : "100644",
      oid: "",
      stage: "0",
      path: relPath,
    };
  }).filter(Boolean);
  return {
    checked: entries.length,
    findings: scanEntries(entries, (entry) => fs.readFileSync(path.join(rootDir, entry.path))),
  };
}

function runSelfTest() {
  const expectRule = (findings, rule, label) => {
    assert.ok(
      findings.some((f) => f.rule === rule),
      `Expected rule "${rule}" for ${label}; got [${findings.map((f) => f.rule).join(", ")}]`
    );
  };
  const expectClean = (findings, label) => {
    assert.deepEqual(findings, [], `Expected clean result for ${label}; got ${JSON.stringify(findings)}`);
  };

  // Path checks: forbidden
  for (const [p, rule] of [
    [".dev.vars", "path-sensitive"],
    [".env.local", "path-sensitive"],
    [".ssh/id_ed25519", "path-forbidden-dir"],
    ["client/config.json", "path-local-config"],
    ["config.json", "path-local-config"],
    ["config.production.json", "path-local-config"],
    ["auth.json-old", "path-local-config"],
    ["auth.json", "path-local-config"],
    ["client/config.json.bak", "path-local-config"],
    ["servers.json", "path-sensitive"],
    ["servers.local.json", "path-sensitive"],
    ["project/_scratch/draft.txt", "path-scratch"],
    ["logs/app.txt", "path-forbidden-dir"],
    ["pw-profile/Default/Cookies", "path-forbidden-dir"],
    ["data/cache.sqlite-wal", "path-forbidden-name"],
    ["tmp/debug.log.1", "path-forbidden-dir"],
    ["notes/file.bak", "path-forbidden-name"],
    ["keys/cert.pem", "path-sensitive"],
    ["keys/client.ppk", "path-forbidden-ext"],
    ["bin/helper.exe", "path-forbidden-ext"],
    ["archive/dump.zip", "path-forbidden-ext"],
    [".git/config", "path-git"],
    ["foo/../bar.mjs", "path-traversal"],
    ["foo\\bar.mjs", "path-separator"],
    ["a.txt:stream", "path-ads"],
    [".vscode/settings.json", "path-forbidden-dir"],
    ["state/storage-state.json", "path-forbidden-name"],
  ]) {
    expectRule(checkReleasePath(p), rule, p);
  }
  expectRule(checkReleasePath("link.mjs", { mode: "120000" }), "git-symlink", "symlink");
  expectRule(checkReleasePath("submod", { mode: "160000" }), "git-submodule", "submodule");
  expectRule(checkReleasePath("conflict.mjs", { stage: "2" }), "git-conflict", "conflict");

  // Path checks: allowed public examples & source
  for (const p of [
    ".dev.vars.example",
    ".env.example",
    ".env.sample",
    ".env.template",
    "servers.example.json",
    "scripts/check-release.mjs",
    "shared/sensitive.mjs",
    "test/hub.test.mjs",
    ".github/workflows/ci.yml",
  ]) {
    expectClean(checkReleasePath(p), p);
  }

  // Content checks: forbidden (values constructed dynamically so this file stays clean)
  const fakePem = ["-----BEGIN", " RSA PRIVATE KEY-----"].join("");
  const fakeSk = ["sk", "proj", "9a8B7c6D5e4F3g2H1i0J9k8L7m6N"].join("-");
  const fakeGh = ["ghp", "9A8b7C6d5E4f3G2h1I0j9K8l7M6n5O4p3Q2r"].join("_");
  const fakeCf = ["cfut", "AbCdEfGhIjKlMnOpQrStUvWxYz012345"].join("_");
  const fakeUrlCred = ["https://", "acct", ":", "r4nd0mP@ss!99", "@", "service.company.org", "/api"].join("");
  const fakePrivIp = ["10", "42", "99", "7"].join(".");
  const fakeTailnet = ["mybox", "tail12345", "ts", "net"].join(".");
  const fakeWorker = ["my-prod-hub", "exampleacct", "workers", "dev"].join(".");
  const fakeHome = ["C:", "Users", "RealPerson99", "secret.cfg"].join("\\");
  const fakeEmail = ["owner", "real-org-example.io"].join("@");
  const fakeStrongHex = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4";
  expectRule(checkReleaseContent("test/a.mjs", fakeSk + "test"), "secret-token", "token with test marker");
  expectRule(checkReleaseContent("test/a.mjs", JSON.stringify({ deviceSecret: fakeStrongHex })), "secret-assignment", "device secret");
  expectRule(checkReleaseContent("deploy.sh", "CLIENT_TOKEN=" + fakeStrongHex), "secret-assignment", "unquoted assignment");

  expectRule(checkReleaseContent("client/a.mjs", fakePem), "private-key", "pem");
  expectRule(checkReleaseContent("client/a.mjs", fakeSk), "secret-token", "sk in client");
  expectRule(checkReleaseContent("test/a.test.mjs", fakeSk), "secret-token", "random sk in test");
  expectRule(checkReleaseContent("client/a.mjs", fakeGh), "secret-token", "ghp in client");
  expectRule(checkReleaseContent("client/a.mjs", fakeCf), "secret-token", "cfut in client");
  expectRule(checkReleaseContent("client/a.mjs", fakeUrlCred), "url-credentials", "url cred");
  expectRule(checkReleaseContent(".dev.vars.example", `ADMIN_PASSWORD=${fakeStrongHex}\n`), "example-real-secret", "dotenv real");
  expectRule(checkReleaseContent("client/a.mjs", `const apiKey = "${fakeStrongHex}";`), "secret-assignment", "hex literal");
  expectRule(checkReleaseContent("docs/a.md", `Authorization: Bearer ${["ctx7sk", "9a8b7c6d5e4f3g2h1i"].join("-")}`), "auth-header-secret", "bearer real");
  expectRule(checkReleaseContent("client/a.mjs", `const u = "${["https://", "bob", ":", "topsecret", "@", "api.example.com", "\""].join("")};`), "url-credentials", "url cred in client");
  expectRule(checkReleaseContent("test/a.test.mjs", `const u = "${["https://", "bob", ":", "topsecret", "@", "real.corp.org", "\""].join("")};`), "url-credentials", "url cred non-example in test");
  expectRule(checkReleaseContent("client/a.mjs", `const u = "http://${fakePrivIp}:8080";`), "private-address", "priv ip");
  expectRule(checkReleaseContent("test/a.test.mjs", `const h = "${fakeTailnet}";`), "private-address", "tailnet in test");
  expectRule(checkReleaseContent("docs/a.md", `https://${fakeWorker}`), "private-address", "real worker url");
  expectRule(checkReleaseContent("docs/a.md", fakeHome), "user-home-path", "home path");
  expectRule(checkReleaseContent("docs/a.md", fakeEmail), "personal-email", "email");

  // Content checks: allowed synthetic & placeholder cases
  expectClean(checkReleaseContent(".dev.vars.example", "ADMIN_PASSWORD=change-me-strong-password\n"), "example placeholder");
  expectClean(checkReleaseContent("docs/a.md", "Authorization: Bearer ctx7sk-..."), "doc bearer placeholder");
  expectClean(checkReleaseContent("docs/a.md", "`Authorization: Bearer ctx7sk-...`"), "doc backtick bearer placeholder");
  expectClean(checkReleaseContent("client/a.mjs", "const url = 'https://xxx.workers.dev';"), "placeholder workers.dev");
  expectClean(checkReleaseContent("SECURITY.md", "Blocks 10.0.0.0/8 and 192.168.0.0/16 and fc00::/7."), "cidr docs");
  expectRule(checkReleaseContent("test/a.test.mjs", `const tok = "${["sk", "test-fake-placeholder-012345"].join("-")}";`), "secret-token", "unreviewed test token");
  expectClean(checkReleaseContent("test/a.test.mjs", `const u = "${["https://", "alice", ":", "supersecret", "@", "example.com", "/api"].join("")}";`), "synthetic url cred test");
  expectClean(checkReleaseContent("test/a.test.mjs", `const u = "${["https://", "bob", ":", "topsecret", "@", "api.example.com"].join("")}";`), "synthetic quoted url cred test");
  expectClean(checkReleaseContent("test/a.test.mjs", `const u = "C:\\\\Users\\\\u";`), "generic test user u");
  expectClean(checkReleaseContent("client/a.mjs", "const token = env.CLIENT_TOKEN;\nconst url = 'https://user:${PASS}@example.com';"), "safe refs");
  expectClean(checkReleaseContent("docs/a.md", "Path example: C:\\Users\\alice\\notes.txt and mailto:user@example.com"), "generic user and example email");

  // Empty index must fail closed
  expectRule(scanEntries([], () => ""), "empty-index", "empty index");

  // Redaction guarantee: formatted output must never contain secret/address values
  const leaked = checkReleaseContent("client/a.mjs", `${fakeSk}\n${fakePrivIp}\n${fakeHome}\n${fakeEmail}\n${fakePem}`);
  const formatted = formatFindings(leaked);
  for (const needle of [fakeSk, fakePrivIp, "RealPerson99", fakeEmail, fakePem]) {
    assert.equal(formatted.includes(needle), false, "Output leaked matched sensitive content!");
  }

  // Temp-dir working-tree smoke test (never touches real repo index)
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "gmh-release-selftest-"));
  try {
    fs.writeFileSync(path.join(tmpDir, "ok.mjs"), "export const ok = true;\n", "utf-8");
    const initRes = spawnSync("git", ["init", "-q"], { cwd: tmpDir, windowsHide: true });
    assert.equal(initRes.status, 0, "git init in temp dir failed");
    const emptyRes = scanEntries(readGitIndexEntries(tmpDir), () => "");
    expectRule(emptyRes, "empty-index", "temp empty git index");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  }

  console.log("[PASS] check-release self-test passed (path, content, synthetic, redaction, empty-index).");
}

function formatFindings(findings) {
  return findings
    .map((f) => {
      const loc = f.line > 0 ? `${f.path}:${f.line}` : f.path;
      return `FAIL [${f.rule}] ${loc} - ${f.reason}`;
    })
    .join("\n");
}

function main(argv = process.argv.slice(2)) {
  const allowed = new Set(["--self-test", "--working-tree", "--index"]);
  for (const arg of argv) {
    if (!allowed.has(arg)) {
      console.error(`FAIL: Unsupported argument "${safePathLabel(arg)}". Use --index (default), --working-tree, or --self-test.`);
      return 1;
    }
  }
  if (argv.includes("--self-test")) {
    runSelfTest();
    return 0;
  }
  if (argv.includes("--working-tree")) {
    const { checked, findings } = scanWorkingTree(ROOT);
    if (findings.length > 0) {
      console.error(formatFindings(findings));
      console.error(`FAIL: release working-tree check found ${findings.length} issue(s) across ${checked} file(s).`);
      return 1;
    }
    console.log(`PASS: release working-tree check passed (${checked} file(s), 0 issues).`);
    return 0;
  }

  const entries = readGitIndexEntries(ROOT);
  const blobMap = readGitBlobsBatch(
    ROOT,
    entries.filter((e) => e.mode !== "120000" && e.mode !== "160000" && e.stage === "0").map((e) => e.oid)
  );
  const findings = scanEntries(entries, (entry) => blobMap.get(entry.oid));
  if (findings.length > 0) {
    console.error(formatFindings(findings));
    console.error(`FAIL: release index check found ${findings.length} issue(s) across ${entries.length} indexed file(s).`);
    return 1;
  }
  console.log(`PASS: release index check passed (${entries.length} indexed file(s), 0 issues).`);
  return 0;
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(import.meta.filename);
if (isMain) {
  process.exit(main());
}
