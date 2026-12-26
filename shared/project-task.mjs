// Shared pure-ESM contract for S11 bounded project task mutations (task_<24hex>).
// Imported by both the Cloudflare Worker gateway and the local Node client.
// Zero Node-only imports; all validators fail closed without throwing.

import {
  containsSensitiveCredential,
  hasNewRedactedPlaceholders,
  hasWindowsAdsColon,
  isSensitivePathSegments,
} from "./sensitive.mjs";

export const PROJECT_TASK_MAX_FILES = 4;
export const PROJECT_TASK_MAX_COMPACT_BYTES = 16 * 1024;
const PROJECT_TASK_MAX_SCOPE_FILES = 16;
const PROJECT_TASK_MAX_PATH_LEN = 120;
const PROJECT_TASK_MAX_REL_SEGMENTS = 16;

const TASK_NAME_RE = /^task_[0-9a-f]{24}$/;
const EXPECTED_SHA256_RE = /^(?:[0-9a-f]{16}|[0-9a-f]{64})$/;
const ALLOWED_SCOPE_LINE_RE = /^[A-Za-z0-9_./-]+$/;
const ALLOWED_EXT_RE = /\.(?:mjs|cjs)$/;
const WIN_RESERVED_DEVICE_RE = /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i;
const FORBIDDEN_DIRS = new Set([".git", "node_modules"]);
const LONE_SURROGATE_RE = /(?:^|[^\uD800-\uDBFF])[\uDC00-\uDFFF]|[\uD800-\uDBFF](?![\uDC00-\uDFFF])/;
const ALLOWED_ITEM_KEYS = new Set(["path", "expected_sha256", "target", "replacement"]);
const UTF8_ENCODER = new TextEncoder();

export const PROJECT_TASK_INPUT_SCHEMA = Object.freeze({
  type: "object",
  properties: Object.freeze({
    files: Object.freeze({
      type: "array",
      minItems: 1,
      maxItems: PROJECT_TASK_MAX_FILES,
      items: Object.freeze({
        type: "object",
        properties: Object.freeze({
          path: Object.freeze({
            type: "string",
            minLength: 1,
            maxLength: PROJECT_TASK_MAX_PATH_LEN,
          }),
          expected_sha256: Object.freeze({
            type: "string",
            pattern: "^(?:[0-9a-f]{16}|[0-9a-f]{64})$",
          }),
          target: Object.freeze({
            type: "string",
            minLength: 1,
          }),
          replacement: Object.freeze({
            type: "string",
          }),
        }),
        required: Object.freeze(["path", "expected_sha256", "target", "replacement"]),
        additionalProperties: false,
      }),
    }),
  }),
  required: Object.freeze(["files"]),
  additionalProperties: false,
});

function isPlainObject(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function getOwnDataValue(obj, key) {
  const desc = Object.getOwnPropertyDescriptor(obj, key);
  if (!desc || !Object.prototype.hasOwnProperty.call(desc, "value")) {
    return { ok: false, value: undefined };
  }
  return { ok: true, value: desc.value };
}

function foldPathKey(p) {
  return String(p).normalize("NFC").toLowerCase();
}

function isSafeRelativeModulePath(raw) {
  if (typeof raw !== "string" || !raw || raw.length > PROJECT_TASK_MAX_PATH_LEN || raw.trim() !== raw) {
    return false;
  }
  if (
    !ALLOWED_SCOPE_LINE_RE.test(raw) ||
    raw.startsWith("/") ||
    raw.endsWith("/") ||
    raw.includes("//") ||
    hasWindowsAdsColon(raw)
  ) {
    return false;
  }
  const segs = raw.split("/");
  if (segs.length < 1 || segs.length > PROJECT_TASK_MAX_REL_SEGMENTS) return false;
  for (const seg of segs) {
    if (!seg || seg.length > PROJECT_TASK_MAX_PATH_LEN) return false;
    if (seg === "." || seg === ".." || /[ .]$/.test(seg)) return false;
    if (WIN_RESERVED_DEVICE_RE.test(seg)) return false;
    if (FORBIDDEN_DIRS.has(foldPathKey(seg))) return false;
  }
  const base = segs[segs.length - 1];
  if (!ALLOWED_EXT_RE.test(base) || base.length <= 4) return false;
  if (isSensitivePathSegments(raw)) return false;
  return true;
}

function parseEditableScope(projectScope) {
  if (typeof projectScope !== "string" || !projectScope || projectScope.includes("\r")) return null;
  const lines = projectScope.split("\n");
  // Must contain 1 entry + at least 1 editable file, at most 16 editable files.
  if (lines.length < 2 || lines.length > 1 + PROJECT_TASK_MAX_SCOPE_FILES) return null;

  const seenFolded = new Set();
  const entry = lines[0];
  if (!isSafeRelativeModulePath(entry)) return null;
  seenFolded.add(foldPathKey(entry));

  const editable = new Set();
  for (let i = 1; i < lines.length; i++) {
    const rel = lines[i];
    if (!isSafeRelativeModulePath(rel)) return null;
    const folded = foldPathKey(rel);
    if (seenFolded.has(folded)) return null;
    seenFolded.add(folded);
    editable.add(rel);
  }
  return editable;
}

function isValidTaskText(str, { allowEmpty }) {
  if (typeof str !== "string") return false;
  if (!allowEmpty && str.length === 0) return false;
  if (str.length > PROJECT_TASK_MAX_COMPACT_BYTES) return false;
  if (str.includes("\0")) return false;
  if (LONE_SURROGATE_RE.test(str)) return false;
  return true;
}

export function isProjectTaskName(originalName) {
  return typeof originalName === "string" && TASK_NAME_RE.test(originalName);
}

export function parseProjectTaskArgs(args, projectScope) {
  try {
    const editableFiles = parseEditableScope(projectScope);
    if (!editableFiles) return null;

    if (!isPlainObject(args)) return null;
    const topKeys = Reflect.ownKeys(args);
    if (topKeys.length !== 1 || topKeys[0] !== "files") return null;
    const filesDesc = getOwnDataValue(args, "files");
    if (!filesDesc.ok) return null;

    const rawFiles = filesDesc.value;
    if (!Array.isArray(rawFiles) || Object.getPrototypeOf(rawFiles) !== Array.prototype) return null;
    if (rawFiles.length < 1 || rawFiles.length > PROJECT_TASK_MAX_FILES) return null;

    // Reject sparse arrays and extra own properties/symbols on the array itself.
    const arrKeys = Reflect.ownKeys(rawFiles);
    if (arrKeys.length !== rawFiles.length + 1) return null;
    for (let i = 0; i < rawFiles.length; i++) {
      const idxKey = String(i);
      const elemDesc = getOwnDataValue(rawFiles, idxKey);
      if (!elemDesc.ok) return null;
    }

    const outFiles = [];
    const seenPaths = new Set();

    for (let i = 0; i < rawFiles.length; i++) {
      const elem = getOwnDataValue(rawFiles, String(i)).value;
      if (!isPlainObject(elem)) return null;

      const itemKeys = Reflect.ownKeys(elem);
      if (itemKeys.length !== ALLOWED_ITEM_KEYS.size) return null;
      for (const k of itemKeys) {
        if (typeof k !== "string" || !ALLOWED_ITEM_KEYS.has(k)) return null;
      }

      const pathDesc = getOwnDataValue(elem, "path");
      const shaDesc = getOwnDataValue(elem, "expected_sha256");
      const targetDesc = getOwnDataValue(elem, "target");
      const repDesc = getOwnDataValue(elem, "replacement");
      if (!pathDesc.ok || !shaDesc.ok || !targetDesc.ok || !repDesc.ok) return null;

      const relPath = pathDesc.value;
      const expectedSha256 = shaDesc.value;
      const target = targetDesc.value;
      const replacement = repDesc.value;

      if (!isSafeRelativeModulePath(relPath)) return null;
      if (!editableFiles.has(relPath)) return null;
      const folded = foldPathKey(relPath);
      if (seenPaths.has(folded)) return null;
      seenPaths.add(folded);

      if (typeof expectedSha256 !== "string" || !EXPECTED_SHA256_RE.test(expectedSha256)) return null;
      if (!isValidTaskText(target, { allowEmpty: false })) return null;
      if (!isValidTaskText(replacement, { allowEmpty: true })) return null;
      if (target === replacement) return null;

      if (containsSensitiveCredential(target) || containsSensitiveCredential(replacement)) return null;
      if (hasNewRedactedPlaceholders(target, replacement)) return null;

      outFiles.push({
        path: relPath,
        expected_sha256: expectedSha256,
        target,
        replacement,
      });
    }

    const result = { files: outFiles };
    const compactBytes = UTF8_ENCODER.encode(JSON.stringify(result)).length;
    if (compactBytes > PROJECT_TASK_MAX_COMPACT_BYTES) return null;
    return result;
  } catch {
    return null;
  }
}
