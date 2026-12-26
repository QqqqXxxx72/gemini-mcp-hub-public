// Read-only Git metadata inspection via injected virtual reader.
// Imports only pure shared/sensitive.mjs rules; zero shell/git execution, zero .git-file following, zero error echoing.

import { containsSensitiveCredential, isSensitivePathSegments } from "../shared/sensitive.mjs";

const HEAD_PATH = ".git/HEAD";
const PACKED_REFS_PATH = ".git/packed-refs";
const HEAD_MAX_BYTES = 1024;
const REF_MAX_BYTES = 1024;
const PACKED_REFS_MAX_BYTES = 1024 * 1024;
const MAX_BRANCH_LEN = 128;
const MAX_BRANCH_DEPTH = 8;
const MAX_SEG_LEN = 64;

const HASH_RE = /^(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$/;
const ALL_ZERO_RE = /^0+$/;
const SYMREF_RE = /^ref: (refs\/heads\/(.+))$/;
const BRANCH_CHAR_RE = /^[A-Za-z0-9._/-]+$/;
const PACKED_REF_RE = /^([0-9a-fA-F]{40}|[0-9a-fA-F]{64}) (refs\/[^\s\x00-\x1f\x7f]+)$/;
const PEELED_RE = /^\^([0-9a-fA-F]{40}|[0-9a-fA-F]{64})$/;
const SECRET_PREFIX_RE = /(?:^|\/)(?:ghp_|github_pat_|gho_|ghu_|ghs_|ghr_|sk-|AKIA|ASIA|xox[baprs]-)/;

const DEVICE_BASENAMES = new Set([
  "CON", "PRN", "AUX", "NUL",
  "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
  "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
]);

const EXTRA_SENSITIVE_BASENAMES = new Set([
  "known_hosts", "credentials", "credential",
  "git-credentials", "kubeconfig", "passwd", "shadow", "htpasswd",
]);

const EXTRA_DISALLOWED_EXT_RE = /\.(?:lock|crt)$/i;

function parseHash(raw) {
  if (typeof raw !== "string" || !HASH_RE.test(raw) || ALL_ZERO_RE.test(raw)) return null;
  return raw.toLowerCase();
}

function stripSingleTrailingEol(text) {
  if (typeof text !== "string" || text.length === 0) return null;
  if (text.charCodeAt(0) === 0xFEFF || text.includes("\0")) return null;
  let line = text;
  if (line.endsWith("\r\n")) line = line.slice(0, -2);
  else if (line.endsWith("\n")) line = line.slice(0, -1);
  if (line.length === 0 || line.includes("\r") || line.includes("\n")) return null;
  return line;
}

function isValidBranchName(branch) {
  if (typeof branch !== "string" || branch.length === 0 || branch.length > MAX_BRANCH_LEN) return false;
  if (!BRANCH_CHAR_RE.test(branch)) return false;
  if (branch.startsWith("/") || branch.endsWith("/") || branch.includes("//") || branch.includes("..")) return false;
  if (SECRET_PREFIX_RE.test(branch)) return false;
  if (containsSensitiveCredential(branch) || isSensitivePathSegments(branch)) return false;

  const segs = branch.split("/");
  if (segs.length > MAX_BRANCH_DEPTH) return false;
  for (const seg of segs) {
    if (seg.length === 0 || seg.length > MAX_SEG_LEN) return false;
    if (seg.startsWith(".") || seg.endsWith(".")) return false;
    if (isSensitivePathSegments(seg) || containsSensitiveCredential(seg)) return false;
    if (EXTRA_DISALLOWED_EXT_RE.test(seg)) return false;
    const dotIdx = seg.indexOf(".");
    const base = dotIdx >= 0 ? seg.slice(0, dotIdx) : seg;
    if (DEVICE_BASENAMES.has(base.toUpperCase())) return false;
    if (EXTRA_SENSITIVE_BASENAMES.has(base.toLowerCase())) return false;
  }
  return true;
}

async function safeRead(read, relative, maxBytes) {
  let value;
  try {
    value = await read(relative, maxBytes);
  } catch {
    return { ok: false, value: null };
  }
  if (value === null) return { ok: true, value: null };
  if (typeof value !== "string") return { ok: false, value: null };
  if (Buffer.byteLength(value, "utf8") > maxBytes) return { ok: false, value: null };
  return { ok: true, value };
}

function lookupPackedRef(text, targetRef) {
  if (text.charCodeAt(0) === 0xFEFF || text.includes("\0")) return { ok: false, hash: null };
  const normalized = text.replace(/\r\n/g, "\n");
  if (normalized.includes("\r")) return { ok: false, hash: null };
  const lines = normalized.split("\n");
  if (lines[lines.length - 1] === "") lines.pop();

  let repoHashLen = 0;
  let prevHashLen = 0;
  let matchHash = null;
  let matchCount = 0;

  for (const line of lines) {
    if (line.length === 0) return { ok: false, hash: null };
    if (line.startsWith("#")) {
      prevHashLen = 0;
      continue;
    }
    if (line.startsWith("^")) {
      if (prevHashLen === 0) return { ok: false, hash: null };
      const peeled = PEELED_RE.exec(line);
      const peeledHash = peeled ? parseHash(peeled[1]) : null;
      if (!peeledHash || peeledHash.length !== prevHashLen) return { ok: false, hash: null };
      prevHashLen = 0;
      continue;
    }
    const m = PACKED_REF_RE.exec(line);
    if (!m) return { ok: false, hash: null };
    const hash = parseHash(m[1]);
    if (!hash) return { ok: false, hash: null };
    if (repoHashLen === 0) repoHashLen = hash.length;
    else if (hash.length !== repoHashLen) return { ok: false, hash: null };
    prevHashLen = hash.length;
    if (m[2] === targetRef) {
      matchCount++;
      if (matchCount > 1) return { ok: false, hash: null };
      matchHash = hash;
    }
  }
  return { ok: true, hash: matchHash };
}

export async function inspectGit(read) {
  if (typeof read !== "function") return { status: "unavailable" };

  const headRes = await safeRead(read, HEAD_PATH, HEAD_MAX_BYTES);
  if (!headRes.ok) return { status: "unavailable" };
  if (headRes.value === null) return { status: "absent" };

  const headLine = stripSingleTrailingEol(headRes.value);
  if (headLine === null) return { status: "unsupported" };

  const detachedHash = parseHash(headLine);
  if (detachedHash !== null) {
    return { status: "detached", branch: null, head: detachedHash };
  }

  const sym = SYMREF_RE.exec(headLine);
  if (!sym) return { status: "unsupported" };
  const targetRef = sym[1];
  const branch = sym[2];
  if (!isValidBranchName(branch)) return { status: "unsupported" };

  const looseRes = await safeRead(read, `.git/refs/heads/${branch}`, REF_MAX_BYTES);
  if (!looseRes.ok) return { status: "unavailable" };
  if (looseRes.value !== null) {
    const looseLine = stripSingleTrailingEol(looseRes.value);
    const looseHash = looseLine === null ? null : parseHash(looseLine);
    if (looseHash === null) return { status: "unsupported" };
    return { status: "attached", branch, head: looseHash };
  }

  const packedRes = await safeRead(read, PACKED_REFS_PATH, PACKED_REFS_MAX_BYTES);
  if (!packedRes.ok) return { status: "unavailable" };
  if (packedRes.value === null) return { status: "unresolved", branch, head: null };

  const packed = lookupPackedRef(packedRes.value, targetRef);
  if (!packed.ok) return { status: "unsupported" };
  if (packed.hash === null) return { status: "unresolved", branch, head: null };
  return { status: "attached", branch, head: packed.hash };
}
