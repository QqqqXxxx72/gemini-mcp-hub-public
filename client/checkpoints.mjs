// Local pre-write snapshot store with Content-Addressable Storage (CAS) + Append-Only JSONL index:
// - Deduplicates identical file contents via SHA-256 blobs under `blobs/<sha256>[.gz]` (gzip >= 4KB).
// - Append-only `index.jsonl` + per-dir RAM cache (periodic atomic compact, crash-safe truncated line recovery).
// - Seamlessly migrates/reads legacy `index.json` and top-level `*.bin` blobs for 100% backward compatibility.

import crypto from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import { promisify } from "node:util";
import zlib from "node:zlib";
import { buildCompactDiff } from "./diff-util.mjs";
import { withPathLocks } from "./path-locks.mjs";
import { resolveSafePath } from "./sandbox.mjs";

const gzipAsync = promisify(zlib.gzip);
const gunzipAsync = promisify(zlib.gunzip);

export const CHECKPOINT_ID_RE = /^chk_[a-z0-9_-]{4,64}$/;
export const MAX_CHECKPOINT_BYTES = 5 * 1024 * 1024;
export const MAX_CHECKPOINTS = 100;
export const MAX_TOTAL_BLOB_BYTES = 50 * 1024 * 1024;
const DIFF_PREVIEW_MAX_BYTES = 512_000;
const GZIP_THRESHOLD_BYTES = 4096;
const COMPACT_EVERY_APPENDS = 100;

const dirLocks = new Map();
// Per-checkpointsDir RAM cache: { entries: Array, knownBlobs: Set<string>, appendsSinceCompact: number, loaded: boolean }
const dirStates = new Map();
// Coalesce concurrent identical CAS writes per (dirKey + sha256)
const inFlightBlobWrites = new Map();
// Active transaction-pinned checkpoint IDs per dirKey: Map<string, Map<string, number>>
const pinnedIdsByDir = new Map();
// Active in-flight capacity reservations per dirKey: Map<string, Map<string, { preQueue: Array, safetyQueue: Array }>>
const reservationsByDir = new Map();
// Journal statuses whose referenced checkpoints may be safely evicted after restart
const CLEANABLE_TX_STATUSES = new Set(["committed", "rolled_back", "recovered"]);
const MAX_HASH_CHECK_BYTES = 8 * 1024 * 1024;

function getDirKey(checkpointsDir) {
  const resolved = path.resolve(String(checkpointsDir));
  return process.platform === "win32" ? resolved.toLowerCase() : resolved;
}

export function sha256BufferHex(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function makeConflictError(message, details = {}) {
  const err = new Error(message);
  err.code = "ECONFLICT";
  err.conflict = true;
  err.details = details;
  return err;
}

export async function verifyLiveTargetMatchesExpected(targetPath, expected, label = path.basename(String(targetPath || "target"))) {
  const exp = expected || { existed: false, kind: "none", size: 0, sha256: null };
  let st = null;
  try {
    st = await fs.lstat(targetPath);
  } catch (err) {
    if (!err || err.code !== "ENOENT") throw err;
  }

  if (!st) {
    if (!exp.existed || exp.kind === "none") {
      return { ok: true, currentKind: "none", currentSha256: null };
    }
    return {
      ok: false,
      reason: "deleted",
      expectedSha256: exp.sha256 || null,
      currentSha256: null,
      error: `External conflict on '${label}': target was deleted after preflight check.`,
    };
  }

  if (st.isSymbolicLink()) {
    return {
      ok: false,
      reason: "symlink_replaced",
      expectedSha256: exp.sha256 || null,
      currentSha256: null,
      error: `External conflict on '${label}': target was replaced with a symbolic link after preflight check.`,
    };
  }

  if (!exp.existed || exp.kind === "none") {
    let curSha = null;
    if (st.isFile() && st.size <= MAX_HASH_CHECK_BYTES) {
      curSha = sha256BufferHex(await fs.readFile(targetPath).catch(() => Buffer.alloc(0)));
    }
    return {
      ok: false,
      reason: "created",
      expectedSha256: null,
      currentSha256: curSha,
      error: `External conflict on '${label}': target was created externally after preflight check.`,
    };
  }

  if (exp.kind === "dir") {
    if (!st.isDirectory()) {
      return {
        ok: false,
        reason: "type_changed",
        expectedSha256: null,
        currentSha256: null,
        error: `External conflict on '${label}': target directory was replaced after preflight check.`,
      };
    }
    return { ok: true, currentKind: "dir", currentSha256: null };
  }

  if (!st.isFile()) {
    return {
      ok: false,
      reason: "type_changed",
      expectedSha256: exp.sha256 || null,
      currentSha256: null,
      error: `External conflict on '${label}': target file type changed after preflight check.`,
    };
  }

  if (exp.sha256) {
    if (exp.size !== undefined && st.size !== exp.size) {
      let curSha = null;
      if (st.size <= MAX_HASH_CHECK_BYTES) {
        try {
          curSha = sha256BufferHex(await fs.readFile(targetPath));
        } catch {}
      }
      return {
        ok: false,
        reason: "modified",
        expectedSha256: exp.sha256,
        currentSha256: curSha,
        error: `External conflict on '${label}': target size changed externally after preflight check (expected ${exp.size}B, actual ${st.size}B).`,
      };
    }
    const curBuf = await fs.readFile(targetPath);
    const curSha = sha256BufferHex(curBuf);
    if (curSha !== exp.sha256) {
      return {
        ok: false,
        reason: "modified",
        expectedSha256: exp.sha256,
        currentSha256: curSha,
        error: `External conflict on '${label}': target content changed externally after preflight check (expected sha256:${exp.sha256.slice(0, 16)}, actual sha256:${curSha.slice(0, 16)}).`,
      };
    }
    return { ok: true, currentKind: "file", currentSha256: curSha };
  }

  return { ok: true, currentKind: "file", currentSha256: null };
}

async function readJournalPinnedIdsUnlocked(checkpointsDir) {
  const pinnedIds = new Set();
  const unreadableJournals = [];
  const txDir = path.join(checkpointsDir, "transactions");
  let files;
  try {
    files = await fs.readdir(txDir);
  } catch (err) {
    if (err?.code === "ENOENT") return { pinnedIds, unreadableJournals };
    unreadableJournals.push({ filePath: txDir, error: err?.message || String(err) });
    return { pinnedIds, unreadableJournals };
  }
  for (const name of files) {
    if (!name.endsWith(".json")) continue;
    const jPath = path.join(txDir, name);
    let journal;
    try {
      journal = JSON.parse(await fs.readFile(jPath, "utf-8"));
    } catch (err) {
      if (err?.code !== "ENOENT") {
        unreadableJournals.push({ filePath: jPath, error: err?.message || String(err) });
      }
      continue;
    }
    if (!journal || typeof journal !== "object") continue;
    if (CLEANABLE_TX_STATUSES.has(journal.status)) continue;
    for (const key of ["files", "conflicts", "failed", "rollbackFailures"]) {
      const list = journal[key];
      if (!Array.isArray(list)) continue;
      for (const item of list) {
        if (item && typeof item.checkpointId === "string" && item.checkpointId) {
          pinnedIds.add(item.checkpointId);
        }
      }
    }
  }
  return { pinnedIds, unreadableJournals };
}

function getReservationRecord(dirKey, token) {
  if (!token) return null;
  const map = reservationsByDir.get(dirKey);
  return map ? map.get(token) || null : null;
}

function getReservedTotalsUnlocked(
  dirKey,
  { excludeToken = "", consumeOneFromToken = "", consumeKind = "pre", consumeSha256 = "" } = {}
) {
  const map = reservationsByDir.get(dirKey);
  if (!map || map.size === 0) return { entries: 0, virtualBlobs: [] };
  let entries = 0;
  const virtualBlobs = [];
  for (const [tok, rec] of map.entries()) {
    if (excludeToken && tok === excludeToken) continue;
    let preList = rec.preQueue;
    let safetyList = rec.safetyQueue;
    if (consumeOneFromToken && tok === consumeOneFromToken) {
      if (consumeKind === "safety" && safetyList.length > 0) {
        safetyList = [...safetyList];
        const idx = consumeSha256 ? safetyList.findIndex((b) => b && b.sha256 === consumeSha256) : -1;
        if (idx >= 0) safetyList.splice(idx, 1);
        else safetyList.shift();
      } else if (consumeKind === "pre" && preList.length > 0) {
        preList = [...preList];
        const idx = consumeSha256 ? preList.findIndex((b) => b && b.sha256 === consumeSha256) : -1;
        if (idx >= 0) preList.splice(idx, 1);
        else preList.shift();
      }
    }
    entries += preList.length + safetyList.length;
    for (const b of preList) {
      if (b && b.sha256 && b.blobRel) {
        virtualBlobs.push({ existed: true, kind: "file", sha256: b.sha256, blobRel: b.blobRel, storedBytes: b.storedBytes });
      }
    }
    for (const b of safetyList) {
      if (b && b.sha256 && b.blobRel) {
        virtualBlobs.push({ existed: true, kind: "file", sha256: b.sha256, blobRel: b.blobRel, storedBytes: b.storedBytes });
      }
    }
  }
  return { entries, virtualBlobs };
}

function consumeReservationSlotUnlocked(dirKey, token, kind = "pre", sha256 = "") {
  const rec = getReservationRecord(dirKey, token);
  if (!rec) return;
  const queue = kind === "safety" ? rec.safetyQueue : rec.preQueue;
  if (queue.length === 0) return;
  if (sha256) {
    const idx = queue.findIndex((b) => b && b.sha256 === sha256);
    if (idx >= 0) {
      queue.splice(idx, 1);
      return;
    }
  }
  queue.shift();
}

async function computeBlobDescriptor(contentBuffer) {
  if (!Buffer.isBuffer(contentBuffer)) {
    return null;
  }
  if (contentBuffer.length > MAX_CHECKPOINT_BYTES) {
    throw new Error(
      `File size (${contentBuffer.length} bytes) exceeds ${MAX_CHECKPOINT_BYTES}-byte (5 MiB) checkpoint limit; refusing unrecoverable operation`
    );
  }
  const sha256 = sha256BufferHex(contentBuffer);
  const useGzip = contentBuffer.length >= GZIP_THRESHOLD_BYTES;
  const blobRel = useGzip ? `${sha256}.gz` : sha256;
  const compressedBuf = useGzip ? await gzipAsync(contentBuffer, { level: 1 }) : contentBuffer;
  return {
    sha256,
    blobRel,
    storedBytes: compressedBuf.length,
    compressed: useGzip,
  };
}

export async function reserveCheckpointBudget({
  checkpointsDir,
  preEditBuffers = [],
  safetyBuffers = [],
} = {}) {
  if (!checkpointsDir || !String(checkpointsDir).trim()) {
    throw new Error("Checkpoints directory is not configured; refusing unrecoverable operation");
  }
  const preDescs = [];
  for (const buf of preEditBuffers) {
    preDescs.push(await computeBlobDescriptor(buf));
  }
  const safetyDescs = [];
  for (const buf of safetyBuffers) {
    safetyDescs.push(await computeBlobDescriptor(buf));
  }
  const dirKey = getDirKey(checkpointsDir);
  await fs.mkdir(checkpointsDir, { recursive: true, mode: 0o700 });
  const token = `res_${Date.now().toString(36)}_${crypto.randomBytes(4).toString("hex")}`;

  return await withDirLock(checkpointsDir, async () => {
    const state = await loadDirStateUnlocked(checkpointsDir);
    const { pinnedIds: journalPinnedIds } = await readJournalPinnedIdsUnlocked(checkpointsDir);
    const otherRes = getReservedTotalsUnlocked(dirKey);
    const ownVirtualBlobs = [];
    for (const d of [...preDescs, ...safetyDescs]) {
      if (d && d.sha256 && d.blobRel) {
        ownVirtualBlobs.push({
          existed: true,
          kind: "file",
          sha256: d.sha256,
          blobRel: d.blobRel,
          storedBytes: d.storedBytes,
        });
      }
    }
    const extraReservedEntries = otherRes.entries + preDescs.length + safetyDescs.length;
    const extraReservedBlobs = [...otherRes.virtualBlobs, ...ownVirtualBlobs];

    // Simulate pruning WITHOUT mutating state or disk so insufficient headroom rejects before any write
    planPruneUnlocked(checkpointsDir, state, {
      journalPinnedIds,
      extraReservedEntries,
      extraReservedBlobs,
      protectHead: false,
    });

    let dirMap = reservationsByDir.get(dirKey);
    if (!dirMap) {
      dirMap = new Map();
      reservationsByDir.set(dirKey, dirMap);
    }
    dirMap.set(token, {
      preQueue: preDescs.map((d) => d || { sha256: "", blobRel: "", storedBytes: 0 }),
      safetyQueue: safetyDescs.map((d) => d || { sha256: "", blobRel: "", storedBytes: 0 }),
    });

    let released = false;
    return {
      token,
      release() {
        if (released) return;
        released = true;
        const map = reservationsByDir.get(dirKey);
        if (!map) return;
        map.delete(token);
        if (map.size === 0) reservationsByDir.delete(dirKey);
      },
    };
  });
}

function getPinnedMap(dirKey) {
  let map = pinnedIdsByDir.get(dirKey);
  if (!map) {
    map = new Map();
    pinnedIdsByDir.set(dirKey, map);
  }
  return map;
}

function addPinUnlocked(dirKey, id) {
  if (!id) return;
  const map = getPinnedMap(dirKey);
  map.set(id, (map.get(id) || 0) + 1);
}

function removePinUnlocked(dirKey, id) {
  if (!id) return;
  const map = pinnedIdsByDir.get(dirKey);
  if (!map) return;
  const cur = map.get(id) || 0;
  if (cur <= 1) map.delete(id);
  else map.set(id, cur - 1);
  if (map.size === 0) pinnedIdsByDir.delete(dirKey);
}

export function pinCheckpoints(checkpointsDir, ids = []) {
  if (!checkpointsDir) return;
  const dirKey = getDirKey(checkpointsDir);
  for (const id of ids) {
    if (id) addPinUnlocked(dirKey, String(id));
  }
}

export function unpinCheckpoints(checkpointsDir, ids = []) {
  if (!checkpointsDir) return;
  const dirKey = getDirKey(checkpointsDir);
  for (const id of ids) {
    if (id) removePinUnlocked(dirKey, String(id));
  }
}

function withDirLock(checkpointsDir, fn) {
  const key = getDirKey(checkpointsDir);
  const prev = dirLocks.get(key) || Promise.resolve();
  const next = prev.catch(() => {}).then(fn);
  const tracked = next
    .then(
      () => {},
      () => {}
    )
    .finally(() => {
      if (dirLocks.get(key) === tracked) {
        dirLocks.delete(key);
      }
    });
  dirLocks.set(key, tracked);
  return next;
}

function assertRestoreNotReadonly(getLiveState) {
  if (typeof getLiveState !== "function") return null;
  const live = getLiveState();
  if (live?.mode === "readonly") {
    throw new Error("[READ-ONLY LOCKED] Gateway is in readonly mode; checkpoint restore is disabled.");
  }
  return live;
}

async function writeFileAtomic(
  targetPath,
  data,
  mode,
  { verifyExpected = null, workspaces = null, ceilingWorkspaces = null, getLiveState = null, rawPath = null, resolveOpts = null } = {}
) {
  const tmpPath = `${targetPath}.tmp-${process.pid}-${crypto.randomBytes(4).toString("hex")}`;
  const writeOpts = mode !== undefined ? { mode } : undefined;
  try {
    await fs.writeFile(tmpPath, data, writeOpts);
    const live = assertRestoreNotReadonly(getLiveState);
    if (verifyExpected) {
      const effectiveWorkspaces = live?.workspaces ?? workspaces;
      if (effectiveWorkspaces && rawPath) {
        const baseOpts = resolveOpts || {
          allowRoot: false,
          followFinalSymlink: false,
          blockSensitive: true,
          intent: "write",
        };
        const reResolved = await resolveSafePath(
          rawPath,
          effectiveWorkspaces,
          Array.isArray(ceilingWorkspaces) ? { ...baseOpts, ceilingWorkspaces } : baseOpts
        );
        const a = process.platform === "win32" ? path.resolve(reResolved).toLowerCase() : path.resolve(reResolved);
        const b = process.platform === "win32" ? path.resolve(targetPath).toLowerCase() : path.resolve(targetPath);
        if (a !== b) {
          throw makeConflictError(`External conflict on '${path.basename(targetPath)}': resolved path changed after preflight check.`);
        }
      }
      const check = await verifyLiveTargetMatchesExpected(targetPath, verifyExpected, path.basename(targetPath));
      if (!check.ok) {
        throw makeConflictError(check.error, check);
      }
    }
    try {
      await fs.rename(tmpPath, targetPath);
    } catch (err) {
      if (err && err.code === "EXDEV") {
        if (verifyExpected) {
          const check2 = await verifyLiveTargetMatchesExpected(targetPath, verifyExpected, path.basename(targetPath));
          if (!check2.ok) {
            throw makeConflictError(check2.error, check2);
          }
        }
        await fs.writeFile(targetPath, data, writeOpts);
      } else {
        throw err;
      }
    }
  } finally {
    await fs.unlink(tmpPath).catch(() => {});
  }
}

function legacyIndexFilePath(checkpointsDir) {
  return path.join(checkpointsDir, "index.json");
}

function jsonlIndexFilePath(checkpointsDir) {
  return path.join(checkpointsDir, "index.jsonl");
}

function blobsDirPath(checkpointsDir) {
  return path.join(checkpointsDir, "blobs");
}

function sanitizeMeta(entry) {
  return {
    id: entry.id,
    tool: entry.tool,
    filePath: entry.filePath,
    existed: Boolean(entry.existed),
    kind: entry.kind,
    sizeBytes: Number(entry.sizeBytes || 0),
    sha256: entry.sha256 || "",
    createdAt: Number(entry.createdAt || 0),
  };
}

function parseJsonlResilient(raw) {
  const newestFirst = [];
  const lines = String(raw || "").split(/\r?\n/);
  for (const line of lines) {
    const t = line.trim();
    if (!t) continue;
    try {
      const obj = JSON.parse(t);
      if (obj && typeof obj === "object" && typeof obj.id === "string") {
        // index.jsonl stores appended history chronologically; newest goes to index 0
        newestFirst.unshift(obj);
      }
    } catch {
      // Tolerate truncated trailing crash line
    }
  }
  return newestFirst;
}

async function loadDirStateUnlocked(checkpointsDir) {
  const dirKey = getDirKey(checkpointsDir);
  const cached = dirStates.get(dirKey);
  const jPath = jsonlIndexFilePath(checkpointsDir);
  const jStat = await fs.stat(jPath).catch(() => null);

  if (cached && cached.loaded) {
    if (jStat) {
      if (jStat.mtimeMs === cached.indexMtimeMs && jStat.size === cached.indexSize) {
        return cached;
      }
    } else if (cached.indexMtimeMs === 0 && cached.indexSize === 0) {
      return cached;
    }
  }

  let entries = [];
  let appendsSinceCompact = 0;

  if (jStat) {
    try {
      const rawJsonl = await fs.readFile(jPath, "utf-8");
      entries = parseJsonlResilient(rawJsonl);
    } catch {}
  } else {
    // Smoothly migrate legacy index.json if present
    try {
      const rawJson = await fs.readFile(legacyIndexFilePath(checkpointsDir), "utf-8");
      const parsed = JSON.parse(rawJson);
      if (Array.isArray(parsed)) entries = parsed;
    } catch {}
  }
  if (entries.length > MAX_CHECKPOINTS) {
    const pinnedMap = pinnedIdsByDir.get(dirKey);
    const { pinnedIds: journalPinnedIds } = await readJournalPinnedIdsUnlocked(checkpointsDir);
    for (let i = entries.length - 1; i >= 0 && entries.length > MAX_CHECKPOINTS; i--) {
      const id = entries[i]?.id;
      if (id && (pinnedMap?.has(id) || journalPinnedIds.has(id))) {
        continue;
      }
      entries.splice(i, 1);
    }
  }

  const knownBlobs = new Set();
  const blobSizes = new Map();
  try {
    const blobFiles = await fs.readdir(blobsDirPath(checkpointsDir));
    for (const bf of blobFiles) knownBlobs.add(bf);
  } catch {}
  for (const e of entries) {
    if (e?.blobRel && e?.storedBytes) {
      blobSizes.set(String(e.blobRel), Number(e.storedBytes));
    }
  }

  const state = {
    entries,
    knownBlobs,
    blobSizes,
    appendsSinceCompact,
    loaded: true,
    indexMtimeMs: jStat ? jStat.mtimeMs : 0,
    indexSize: jStat ? jStat.size : 0,
  };
  dirStates.set(dirKey, state);
  return state;
}

async function refreshIndexStatUnlocked(checkpointsDir, state) {
  const st = await fs.stat(jsonlIndexFilePath(checkpointsDir)).catch(() => null);
  state.indexMtimeMs = st ? st.mtimeMs : 0;
  state.indexSize = st ? st.size : 0;
}

async function compactIndexUnlocked(checkpointsDir, state) {
  // Store oldest->newest so appending future entries chronologically preserves order
  const chronological = [...state.entries].reverse();
  const payload = chronological.map((e) => JSON.stringify(e)).join("\n") + (chronological.length ? "\n" : "");
  await writeFileAtomic(jsonlIndexFilePath(checkpointsDir), payload, 0o600);
  state.appendsSinceCompact = 0;
  await refreshIndexStatUnlocked(checkpointsDir, state);
}

function computeActiveBlobBytes(list) {
  const seenSha = new Set();
  let total = 0;
  for (const e of list) {
    if (!e || !e.existed || e.kind !== "file") continue;
    const sha = e.sha256;
    if (sha && e.blobRel) {
      if (seenSha.has(sha)) continue;
      seenSha.add(sha);
    }
    total += Number(e.storedBytes || e.sizeBytes || 0);
  }
  return total;
}

function planPruneUnlocked(
  checkpointsDir,
  state,
  {
    journalPinnedIds = null,
    extraReservedEntries = 0,
    extraReservedBlobs = [],
    protectHead = true,
  } = {}
) {
  const dirKey = getDirKey(checkpointsDir);
  const pinnedMap = pinnedIdsByDir.get(dirKey);
  const nextEntries = [...state.entries];
  const minProtectedIdx = protectHead ? 1 : 0;
  const calcBytes = (list) =>
    extraReservedBlobs.length > 0 ? computeActiveBlobBytes([...list, ...extraReservedBlobs]) : computeActiveBlobBytes(list);
  let totalBytes = calcBytes(nextEntries);
  const dropped = [];

  for (
    let i = nextEntries.length - 1;
    i >= minProtectedIdx && (nextEntries.length + extraReservedEntries > MAX_CHECKPOINTS || totalBytes > MAX_TOTAL_BLOB_BYTES);
    i--
  ) {
    const candidate = nextEntries[i];
    if (candidate?.id && (pinnedMap?.has(candidate.id) || journalPinnedIds?.has(candidate.id))) {
      continue;
    }
    nextEntries.splice(i, 1);
    dropped.push(candidate);
    totalBytes = calcBytes(nextEntries);
  }

  if (totalBytes > MAX_TOTAL_BLOB_BYTES) {
    throw new Error(
      `Checkpoints storage budget exceeded (${totalBytes} > ${MAX_TOTAL_BLOB_BYTES} bytes); cannot store snapshot safely`
    );
  }
  if (nextEntries.length + extraReservedEntries > MAX_CHECKPOINTS) {
    throw new Error(
      `Checkpoints entry cap exceeded (${nextEntries.length + extraReservedEntries} > ${MAX_CHECKPOINTS} pinned/reserved entries); cannot store snapshot safely`
    );
  }

  if (dropped.length === 0) {
    return { nextEntries, pruned: false, blobsToDelete: [], legacyBlobsToDelete: [] };
  }

  // Build refset of still-referenced CAS blobs + legacy blobs (without deleting anything on disk yet)
  const remainingRefs = new Set();
  for (const e of nextEntries) {
    if (e?.blobRel) remainingRefs.add(String(e.blobRel));
    if (e?.blobFile) remainingRefs.add(String(e.blobFile));
  }

  const blobsToDelete = [];
  const legacyBlobsToDelete = [];
  const seenCas = new Set();
  const seenLegacy = new Set();
  for (const d of dropped) {
    if (d.blobRel && !remainingRefs.has(String(d.blobRel))) {
      const cleanName = path.basename(String(d.blobRel));
      if (!seenCas.has(cleanName)) {
        seenCas.add(cleanName);
        blobsToDelete.push(cleanName);
      }
    }
    if (d.blobFile && !remainingRefs.has(String(d.blobFile))) {
      const cleanLegacy = path.basename(String(d.blobFile));
      if (!seenLegacy.has(cleanLegacy)) {
        seenLegacy.add(cleanLegacy);
        legacyBlobsToDelete.push(cleanLegacy);
      }
    }
  }
  return { nextEntries, pruned: true, blobsToDelete, legacyBlobsToDelete };
}

async function cleanupPrunedBlobsUnlocked(checkpointsDir, state, { blobsToDelete = [], legacyBlobsToDelete = [] } = {}) {
  for (const cleanName of blobsToDelete) {
    try {
      await fs.unlink(path.join(blobsDirPath(checkpointsDir), cleanName));
      state.knownBlobs.delete(cleanName);
      state.blobSizes?.delete(cleanName);
    } catch (err) {
      if (err?.code === "ENOENT") {
        state.knownBlobs.delete(cleanName);
        state.blobSizes?.delete(cleanName);
      }
    }
  }
  for (const cleanLegacy of legacyBlobsToDelete) {
    await fs.unlink(path.join(checkpointsDir, cleanLegacy)).catch(() => {});
  }
}

async function ensureCasBlobPresentUnlocked(checkpointsDir, state, contentBuffer, blobMeta) {
  const { sha256, blobName, compressed } = blobMeta;
  const dir = blobsDirPath(checkpointsDir);
  const fullBlobPath = path.join(dir, blobName);
  let storedBytes = blobMeta.storedBytes;
  let present = false;
  try {
    const st = await fs.stat(fullBlobPath);
    if (st.isFile() && (contentBuffer.length === 0 ? st.size >= 0 : st.size > 0)) {
      present = true;
      storedBytes = st.size;
    }
  } catch {}
  if (!present) {
    await fs.mkdir(dir, { recursive: true, mode: 0o700 });
    const outBuf = compressed ? await gzipAsync(contentBuffer, { level: 1 }) : contentBuffer;
    storedBytes = outBuf.length;
    await writeFileAtomic(fullBlobPath, outBuf, 0o600);
  }
  state.knownBlobs.add(blobName);
  state.blobSizes?.set(blobName, storedBytes);
  return { sha256, blobName, compressed, storedBytes };
}

async function ensureCasBlob(checkpointsDir, contentBuffer) {
  const dirKey = getDirKey(checkpointsDir);
  const sha256 = crypto.createHash("sha256").update(contentBuffer).digest("hex");
  const useGzip = contentBuffer.length >= GZIP_THRESHOLD_BYTES;
  const blobName = useGzip ? `${sha256}.gz` : sha256;
  const inflightKey = `${dirKey}:${blobName}`;

  const state = dirStates.get(dirKey);
  if (state?.knownBlobs.has(blobName)) {
    const cachedStored = state.blobSizes?.get(blobName);
    return {
      sha256,
      blobName,
      compressed: useGzip,
      deduped: true,
      storedBytes: cachedStored !== undefined ? cachedStored : contentBuffer.length,
    };
  }

  if (inFlightBlobWrites.has(inflightKey)) {
    return await inFlightBlobWrites.get(inflightKey);
  }

  const task = (async () => {
    const dir = blobsDirPath(checkpointsDir);
    await fs.mkdir(dir, { recursive: true, mode: 0o700 });
    const fullBlobPath = path.join(dir, blobName);

    let exists = false;
    let existingSize = 0;
    try {
      const st = await fs.stat(fullBlobPath);
      if (st.isFile() && (contentBuffer.length === 0 ? st.size >= 0 : st.size > 0)) {
        exists = true;
        existingSize = st.size;
      }
    } catch {}

    let storedBytes = existingSize || contentBuffer.length;
    if (!exists) {
      const outBuf = useGzip ? await gzipAsync(contentBuffer, { level: 1 }) : contentBuffer;
      storedBytes = outBuf.length;
      await writeFileAtomic(fullBlobPath, outBuf, 0o600);
    }

    const curState = dirStates.get(dirKey);
    if (curState) {
      curState.knownBlobs.add(blobName);
      curState.blobSizes?.set(blobName, storedBytes);
    }
    return { sha256, blobName, compressed: useGzip, deduped: exists, storedBytes };
  })().finally(() => {
    inFlightBlobWrites.delete(inflightKey);
  });

  inFlightBlobWrites.set(inflightKey, task);
  return await task;
}

async function persistCheckpointRecordUnlocked(
  checkpointsDir,
  state,
  rec,
  { pin = false, reservationToken = "", reservationKind = "pre" } = {}
) {
  const dirKey = getDirKey(checkpointsDir);
  const prevEntries = [...state.entries];
  const prevAppends = state.appendsSinceCompact;
  const prevKnownBlobs = new Set(state.knownBlobs);
  const prevBlobSizes = new Map(state.blobSizes || []);

  if (pin) addPinUnlocked(dirKey, rec.id);
  state.entries.unshift(rec);

  try {
    // P1-09 + H1/H3: Respect both RAM pins, disk journal pins, and active reservation leases.
    // Persist index FIRST -> delete unreferenced blobs ONLY after index succeeds.
    const { pinnedIds: journalPinnedIds } = await readJournalPinnedIdsUnlocked(checkpointsDir);
    const reserved = getReservedTotalsUnlocked(dirKey, {
      consumeOneFromToken: reservationToken,
      consumeKind: reservationKind,
      consumeSha256: rec.sha256,
    });
    const prunePlan = planPruneUnlocked(checkpointsDir, state, {
      journalPinnedIds,
      extraReservedEntries: reserved.entries,
      extraReservedBlobs: reserved.virtualBlobs,
      protectHead: true,
    });
    state.entries = prunePlan.nextEntries;
    state.appendsSinceCompact++;

    if (prunePlan.pruned || state.appendsSinceCompact >= COMPACT_EVERY_APPENDS) {
      await compactIndexUnlocked(checkpointsDir, state);
    } else {
      const line = `${JSON.stringify(rec)}\n`;
      const jPath = jsonlIndexFilePath(checkpointsDir);
      try {
        await fs.appendFile(jPath, line, { mode: 0o600 });
      } catch (err) {
        if (err?.code === "ENOENT") {
          await fs.mkdir(checkpointsDir, { recursive: true, mode: 0o700 });
          await fs.appendFile(jPath, line, { mode: 0o600 });
        } else {
          throw err;
        }
      }
      await refreshIndexStatUnlocked(checkpointsDir, state);
    }

    if (reservationToken) {
      consumeReservationSlotUnlocked(dirKey, reservationToken, reservationKind, rec.sha256);
    }
    if (prunePlan.pruned) {
      await cleanupPrunedBlobsUnlocked(checkpointsDir, state, prunePlan);
    }
  } catch (err) {
    state.entries = prevEntries;
    state.appendsSinceCompact = prevAppends;
    state.knownBlobs = prevKnownBlobs;
    state.blobSizes = prevBlobSizes;
    if (pin) removePinUnlocked(dirKey, rec.id);
    dirStates.delete(dirKey);
    throw err;
  }
}

export async function captureCheckpoint({
  checkpointsDir,
  tool,
  filePath,
  existed,
  kind = "file",
  contentBuffer = null,
  pin = false,
  reservationToken = "",
}) {
  if (!checkpointsDir || !String(checkpointsDir).trim()) {
    throw new Error("Checkpoints directory is not configured; refusing unrecoverable operation");
  }
  const didExist = Boolean(existed);
  const resolvedKind = didExist ? kind : "none";
  if (didExist && resolvedKind === "file") {
    if (!Buffer.isBuffer(contentBuffer)) {
      throw new Error("Original file bytes are required to create safety checkpoint");
    }
    if (contentBuffer.length > MAX_CHECKPOINT_BYTES) {
      throw new Error(
        `File size (${contentBuffer.length} bytes) exceeds ${MAX_CHECKPOINT_BYTES}-byte (5 MiB) checkpoint limit; refusing unrecoverable operation`
      );
    }
  }

  const dirKey = getDirKey(checkpointsDir);
  const preState = dirStates.get(dirKey);
  if (!preState?.loaded) {
    await fs.mkdir(checkpointsDir, { recursive: true, mode: 0o700 });
  }

  // Heavy work (SHA-256 + optional gzip + CAS blob write) happens outside dirLock!
  let blobMeta = null;

  if (didExist && resolvedKind === "file") {
    blobMeta = await ensureCasBlob(checkpointsDir, contentBuffer);
  }

  return await withDirLock(checkpointsDir, async () => {
    const state = await loadDirStateUnlocked(checkpointsDir);
    let blobRel = "";
    let sha256 = "";
    let compressed = false;
    let sizeBytes = 0;
    let storedBytes = 0;
    if (blobMeta) {
      // Re-verify (or recreate) CAS blob under dirLock before persisting index so concurrent prune cannot leave dangling refs.
      const verified = await ensureCasBlobPresentUnlocked(checkpointsDir, state, contentBuffer, blobMeta);
      sizeBytes = contentBuffer.length;
      sha256 = verified.sha256;
      blobRel = verified.blobName;
      compressed = verified.compressed;
      storedBytes = verified.storedBytes;
    }

    const id = `chk_${Date.now().toString(36)}_${crypto.randomBytes(4).toString("hex")}`;
    const rec = {
      id,
      tool: String(tool || ""),
      filePath: String(filePath || ""),
      existed: didExist,
      kind: resolvedKind,
      sizeBytes,
      storedBytes,
      sha256,
      blobRel,
      compressed,
      createdAt: Date.now(),
    };
    await persistCheckpointRecordUnlocked(checkpointsDir, state, rec, {
      pin,
      reservationToken,
      reservationKind: "pre",
    });
    return id;
  });
}

export async function listCheckpoints({ checkpointsDir, limit = 20, pathFilter = "" } = {}) {
  if (!checkpointsDir) return [];
  const cap = Math.max(1, Math.min(Math.trunc(Number(limit) || 20), 50));
  const needle = String(pathFilter || "").trim().toLowerCase();
  const entries = await withDirLock(checkpointsDir, async () => {
    const state = await loadDirStateUnlocked(checkpointsDir);
    return state.entries;
  });
  const filtered = needle
    ? entries.filter((e) => String(e?.filePath || "").toLowerCase().includes(needle))
    : entries;
  return filtered.slice(0, cap).map(sanitizeMeta);
}

async function readCheckpointBlob(checkpointsDir, entry) {
  let rawBuf = null;
  let isGz = Boolean(entry.compressed);

  if (entry.blobRel) {
    const relName = path.basename(String(entry.blobRel));
    try {
      rawBuf = await fs.readFile(path.join(blobsDirPath(checkpointsDir), relName));
      if (relName.endsWith(".gz")) isGz = true;
    } catch (err) {
      if (err?.code === "ENOENT") {
        throw new Error(`Checkpoint blob missing (may have been pruned): ${entry.id}`);
      }
      throw err;
    }
  } else if (entry.blobFile) {
    const blobName = path.basename(String(entry.blobFile));
    try {
      rawBuf = await fs.readFile(path.join(checkpointsDir, blobName));
    } catch (err) {
      if (err?.code === "ENOENT") {
        throw new Error(`Checkpoint blob missing (may have been pruned): ${entry.id}`);
      }
      throw err;
    }
  } else {
    throw new Error(`Checkpoint blob metadata missing for ${entry.id}`);
  }

  const blobBuf = isGz ? await gunzipAsync(rawBuf) : rawBuf;
  if (entry.sha256) {
    const actualSha = crypto.createHash("sha256").update(blobBuf).digest("hex");
    if (actualSha !== entry.sha256) {
      throw new Error(`Checkpoint blob integrity check failed for ${entry.id}`);
    }
  }
  return blobBuf;
}

export async function peekCheckpointMeta({ checkpointsDir, checkpointId } = {}) {
  if (!checkpointsDir) {
    throw new Error("Checkpoints directory is not configured");
  }
  const id = String(checkpointId || "").trim();
  if (!CHECKPOINT_ID_RE.test(id)) {
    throw new Error(`Invalid checkpoint_id: ${id || "(empty)"}`);
  }
  return await withDirLock(checkpointsDir, async () => {
    const state = await loadDirStateUnlocked(checkpointsDir);
    const entry = state.entries.find((e) => e && e.id === id);
    if (!entry) {
      throw new Error(`Checkpoint not found: ${id}`);
    }
    return sanitizeMeta(entry);
  });
}

async function prepareRestorePlanUnlocked({
  checkpointsDir,
  state,
  checkpointId,
  workspaces,
  ceilingWorkspaces = null,
  expectedLiveSha256 = null,
}) {
  const entry = state.entries.find((e) => e && e.id === checkpointId);
  if (!entry) {
    throw new Error(`Checkpoint not found: ${checkpointId}`);
  }

  const targetPath = await resolveSafePath(entry.filePath, workspaces, {
    allowRoot: false,
    followFinalSymlink: false,
    blockSensitive: true,
    intent: "write",
    ...(Array.isArray(ceilingWorkspaces) ? { ceilingWorkspaces } : {}),
  });

  let blobBuf = null;
  if (entry.existed && entry.kind === "file") {
    blobBuf = await readCheckpointBlob(checkpointsDir, entry);
  }

  let currentStat = null;
  try {
    currentStat = await fs.lstat(targetPath);
  } catch (err) {
    if (!err || err.code !== "ENOENT") throw err;
  }

  if (currentStat && currentStat.isSymbolicLink()) {
    throw new Error("Cannot restore over a symbolic link");
  }

  let currentBuf = null;
  let currentText = "";
  let safetyExisted = false;
  let safetyKind = "none";

  if (!currentStat) {
    safetyExisted = false;
    safetyKind = "none";
  } else if (currentStat.isDirectory()) {
    if (!entry.existed) {
      throw new Error("Cannot remove directory during rollback of newly created file");
    }
    if (entry.kind === "file") {
      throw new Error("Cannot overwrite directory with file checkpoint");
    }
    safetyExisted = true;
    safetyKind = "dir";
  } else if (currentStat.isFile()) {
    if (entry.kind === "dir") {
      throw new Error("Cannot restore directory over an existing file");
    }
    safetyExisted = true;
    safetyKind = "file";
    if (currentStat.size > MAX_CHECKPOINT_BYTES) {
      throw new Error(
        `Cannot restore checkpoint ${entry.id}: current file '${path.basename(targetPath)}' (${currentStat.size} bytes) exceeds ${MAX_CHECKPOINT_BYTES}-byte (5 MiB) safety snapshot limit; aborting to preserve current content`
      );
    }
    currentBuf = await fs.readFile(targetPath);
    if (currentBuf.length <= DIFF_PREVIEW_MAX_BYTES) {
      currentText = currentBuf.toString("utf-8");
    }
  } else {
    throw new Error("Unsupported file type at target path");
  }

  const currentSha256 = currentBuf ? sha256BufferHex(currentBuf) : null;
  // Transaction compensation ONLY: manual user restore must not compare live file to entry.sha256
  if (expectedLiveSha256) {
    if (!safetyExisted || safetyKind !== "file" || currentSha256 !== expectedLiveSha256) {
      throw makeConflictError(
        `External conflict on '${path.basename(targetPath)}': target changed before compensating restore (expected sha256:${expectedLiveSha256.slice(0, 16)}, actual ${currentSha256 ? `sha256:${currentSha256.slice(0, 16)}` : safetyKind}).`,
        {
          ok: false,
          reason: safetyExisted ? "modified" : "deleted",
          expectedSha256: expectedLiveSha256,
          currentSha256,
        }
      );
    }
  }

  return {
    entry,
    targetPath,
    blobBuf,
    currentStat,
    currentBuf,
    currentText,
    safetyExisted,
    safetyKind,
    expectedPreApply: {
      existed: safetyExisted,
      kind: safetyKind,
      size: currentBuf ? currentBuf.length : 0,
      sha256: currentSha256,
    },
  };
}

async function createSafetyCheckpointUnlocked({
  checkpointsDir,
  state,
  plan,
  toolName = "rollback",
  pin = false,
  reservationToken = "",
}) {
  let sBlobRel = "";
  let sSha = "";
  let sGz = false;
  let sSize = 0;
  let sStored = 0;
  if (plan.safetyExisted && plan.safetyKind === "file" && Buffer.isBuffer(plan.currentBuf)) {
    sSize = plan.currentBuf.length;
    const bMeta = await ensureCasBlob(checkpointsDir, plan.currentBuf);
    const verified = await ensureCasBlobPresentUnlocked(checkpointsDir, state, plan.currentBuf, bMeta);
    sSha = verified.sha256;
    sBlobRel = verified.blobName;
    sGz = verified.compressed;
    sStored = verified.storedBytes;
  }

  const safetyCheckpointId = `chk_${Date.now().toString(36)}_${crypto.randomBytes(4).toString("hex")}`;
  const safetyRec = {
    id: safetyCheckpointId,
    tool: toolName,
    filePath: plan.targetPath,
    existed: plan.safetyExisted,
    kind: plan.safetyKind,
    sizeBytes: sSize,
    storedBytes: sStored,
    sha256: sSha,
    blobRel: sBlobRel,
    compressed: sGz,
    createdAt: Date.now(),
  };
  await persistCheckpointRecordUnlocked(checkpointsDir, state, safetyRec, {
    pin,
    reservationToken,
    reservationKind: "safety",
  });
  return safetyCheckpointId;
}

async function applyRestorePlan(plan, { workspaces = null, ceilingWorkspaces = null, getLiveState = null } = {}) {
  const live = assertRestoreNotReadonly(getLiveState);
  const effectiveWorkspaces = live?.workspaces ?? workspaces;
  const { entry, targetPath, blobBuf, currentStat, currentText, expectedPreApply } = plan;
  let restoredText = "";
  let actionDesc = "";
  let expectedPostKind = "none";
  let expectedPostSha256 = null;
  if (!entry.existed) {
    if (currentStat && currentStat.isFile()) {
      const check = await verifyLiveTargetMatchesExpected(targetPath, expectedPreApply, path.basename(targetPath));
      if (!check.ok) {
        throw makeConflictError(check.error, check);
      }
      assertRestoreNotReadonly(getLiveState);
      if (effectiveWorkspaces) {
        await resolveSafePath(entry.filePath, effectiveWorkspaces, {
          allowRoot: false,
          followFinalSymlink: false,
          blockSensitive: true,
          intent: "write",
          ...(Array.isArray(ceilingWorkspaces) ? { ceilingWorkspaces } : {}),
        });
      }
      await fs.unlink(targetPath);
      actionDesc = "removed file created after checkpoint";
    } else {
      const check = await verifyLiveTargetMatchesExpected(targetPath, expectedPreApply, path.basename(targetPath));
      if (!check.ok) {
        throw makeConflictError(check.error, check);
      }
      actionDesc = "target already absent";
    }
    expectedPostKind = "none";
  } else if (entry.kind === "dir") {
    const check = await verifyLiveTargetMatchesExpected(targetPath, expectedPreApply, path.basename(targetPath));
    if (!check.ok) {
      throw makeConflictError(check.error, check);
    }
    assertRestoreNotReadonly(getLiveState);
    if (effectiveWorkspaces) {
      await resolveSafePath(entry.filePath, effectiveWorkspaces, {
        allowRoot: false,
        followFinalSymlink: false,
        blockSensitive: true,
        intent: "write",
        ...(Array.isArray(ceilingWorkspaces) ? { ceilingWorkspaces } : {}),
      });
    }
    await fs.mkdir(targetPath, { recursive: true });
    actionDesc = "restored directory";
    expectedPostKind = "dir";
  } else {
    assertRestoreNotReadonly(getLiveState);
    await fs.mkdir(path.dirname(targetPath), { recursive: true });
    await writeFileAtomic(targetPath, blobBuf, currentStat?.isFile() ? currentStat.mode : undefined, {
      verifyExpected: expectedPreApply,
      workspaces: effectiveWorkspaces,
      ceilingWorkspaces,
      getLiveState,
      rawPath: entry.filePath,
      resolveOpts: {
        allowRoot: false,
        followFinalSymlink: false,
        blockSensitive: true,
        intent: "write",
      },
    });
    if (blobBuf.length <= DIFF_PREVIEW_MAX_BYTES) {
      restoredText = blobBuf.toString("utf-8");
    }
    actionDesc = `restored ${blobBuf.length} bytes`;
    expectedPostKind = "file";
    expectedPostSha256 = sha256BufferHex(blobBuf);
  }
  const diff = buildCompactDiff(currentText, restoredText, targetPath);
  return { diff, actionDesc, expectedPostKind, expectedPostSha256 };
}

async function revertAppliedRestorePlan(plan, appliedInfo = null) {
  const { targetPath, safetyExisted, safetyKind, currentBuf, currentStat } = plan;

  // P1-10: Verify live disk target still matches what THIS restore transaction wrote before compensating revert
  if (appliedInfo) {
    let liveStat = null;
    try {
      liveStat = await fs.lstat(targetPath);
    } catch (err) {
      if (err?.code !== "ENOENT") throw err;
    }

    if (appliedInfo.expectedPostKind === "none") {
      if (liveStat) {
        return {
          status: "conflict",
          expectedSha256: null,
          currentSha256: liveStat.isFile() ? sha256BufferHex(await fs.readFile(targetPath).catch(() => Buffer.alloc(0))) : null,
          error: "Target was created externally before compensating revert; preserved latest content",
        };
      }
    } else if (appliedInfo.expectedPostKind === "dir") {
      if (!liveStat || liveStat.isSymbolicLink() || !liveStat.isDirectory()) {
        return {
          status: "conflict",
          expectedSha256: null,
          currentSha256: null,
          error: "Target directory changed externally before compensating revert; preserved latest content",
        };
      }
    } else if (appliedInfo.expectedPostKind === "file") {
      if (!liveStat || liveStat.isSymbolicLink() || !liveStat.isFile()) {
        return {
          status: "conflict",
          expectedSha256: appliedInfo.expectedPostSha256,
          currentSha256: null,
          error: "Target file was removed or replaced externally before compensating revert; preserved latest state",
        };
      }
      const liveBuf = await fs.readFile(targetPath);
      const liveSha = sha256BufferHex(liveBuf);
      if (liveSha !== appliedInfo.expectedPostSha256) {
        return {
          status: "conflict",
          expectedSha256: appliedInfo.expectedPostSha256,
          currentSha256: liveSha,
          error: "Target file changed externally before compensating revert; preserved latest content",
        };
      }
    }
  }

  const verifyExpected = appliedInfo
    ? appliedInfo.expectedPostKind === "none"
      ? { existed: false, kind: "none", size: 0, sha256: null }
      : appliedInfo.expectedPostKind === "dir"
        ? { existed: true, kind: "dir", size: 0, sha256: null }
        : { existed: true, kind: "file", sha256: appliedInfo.expectedPostSha256 }
    : null;

  if (!safetyExisted) {
    if (verifyExpected) {
      const check = await verifyLiveTargetMatchesExpected(targetPath, verifyExpected, path.basename(targetPath));
      if (!check.ok) {
        return {
          status: "conflict",
          expectedSha256: verifyExpected.sha256 || null,
          currentSha256: check.currentSha256 || null,
          error: check.error,
        };
      }
    }
    await fs.unlink(targetPath).catch((e) => {
      if (e?.code !== "ENOENT") throw e;
    });
    return { status: "reverted" };
  }
  if (safetyKind === "dir") {
    await fs.mkdir(targetPath, { recursive: true });
    return { status: "reverted" };
  }
  await fs.mkdir(path.dirname(targetPath), { recursive: true });
  try {
    await writeFileAtomic(targetPath, currentBuf, currentStat?.isFile() ? currentStat.mode : undefined, {
      verifyExpected,
    });
  } catch (err) {
    if (err?.conflict) {
      return {
        status: "conflict",
        expectedSha256: err.details?.expectedSha256 || verifyExpected?.sha256 || null,
        currentSha256: err.details?.currentSha256 || null,
        error: err.message,
      };
    }
    throw err;
  }
  return { status: "reverted" };
}

export async function restoreCheckpoint({
  checkpointsDir,
  checkpointId,
  workspaces = [],
  ceilingWorkspaces = null,
  getLiveState = null,
  _skipPathLock = false,
  _expectedLiveSha256 = null,
  _reservationToken = "",
  signal = null,
} = {}) {
  if (!checkpointsDir) {
    throw new Error("Checkpoints directory is not configured");
  }
  const id = String(checkpointId || "").trim();
  if (!CHECKPOINT_ID_RE.test(id)) {
    throw new Error(`Invalid checkpoint_id: ${id || "(empty)"}`);
  }

  const executeLocked = async () => {
    return await withDirLock(checkpointsDir, async () => {
      const live = assertRestoreNotReadonly(getLiveState);
      const effectiveWorkspaces = live?.workspaces ?? workspaces;
      const state = await loadDirStateUnlocked(checkpointsDir);
      const plan = await prepareRestorePlanUnlocked({
        checkpointsDir,
        state,
        checkpointId: id,
        workspaces: effectiveWorkspaces,
        ceilingWorkspaces,
        expectedLiveSha256: _expectedLiveSha256,
      });
      const safetyCheckpointId = await createSafetyCheckpointUnlocked({
        checkpointsDir,
        state,
        plan,
        toolName: "rollback",
        reservationToken: _reservationToken,
      });
      const { diff, actionDesc } = await applyRestorePlan(plan, {
        workspaces: effectiveWorkspaces,
        ceilingWorkspaces,
        getLiveState,
      });
      return {
        ok: true,
        text:
          `restored checkpoint ${plan.entry.id} (${actionDesc}) -> ${plan.targetPath}` +
          (safetyCheckpointId ? `\nsafety_checkpoint_id: ${safetyCheckpointId}` : ""),
        meta: {
          filePath: plan.targetPath,
          diff,
          checkpointId: safetyCheckpointId,
          restoredFrom: plan.entry.id,
        },
      };
    });
  };

  if (_skipPathLock) {
    return await executeLocked();
  }

  // Acquire pathLock BEFORE dirLock to enforce strict lock hierarchy: pathLock -> dirLock
  const initLive = assertRestoreNotReadonly(getLiveState);
  const initWorkspaces = initLive?.workspaces ?? workspaces;
  const meta = await peekCheckpointMeta({ checkpointsDir, checkpointId: id });
  const lockTargetPath = await resolveSafePath(meta.filePath, initWorkspaces, {
    allowRoot: false,
    followFinalSymlink: false,
    blockSensitive: true,
    intent: "write",
    ...(Array.isArray(ceilingWorkspaces) ? { ceilingWorkspaces } : {}),
  });
  return await withPathLocks([lockTargetPath], executeLocked, { signal });
}

export async function restoreCheckpointsBatch({
  checkpointsDir,
  checkpointIds = [],
  workspaces = [],
  ceilingWorkspaces = null,
  getLiveState = null,
  batchId = "",
  signal = null,
} = {}) {
  if (!checkpointsDir) {
    throw new Error("Checkpoints directory is not configured");
  }
  if (!Array.isArray(checkpointIds) || checkpointIds.length === 0 || checkpointIds.length > 50) {
    throw new Error("checkpoint_ids must be a non-empty array of 1 to 50 checkpoint IDs");
  }
  const cleanIds = [];
  const seenIds = new Set();
  for (const rawId of checkpointIds) {
    const id = String(rawId || "").trim();
    if (!CHECKPOINT_ID_RE.test(id)) {
      throw new Error(`Invalid checkpoint_id in batch: ${id || "(empty)"}`);
    }
    if (seenIds.has(id)) {
      throw new Error(`Duplicate checkpoint_id in batch: ${id}`);
    }
    seenIds.add(id);
    cleanIds.push(id);
  }

  const initLive = assertRestoreNotReadonly(getLiveState);
  const initWorkspaces = initLive?.workspaces ?? workspaces;
  const lockTargets = [];
  const seenPaths = new Set();
  for (const id of cleanIds) {
    const meta = await peekCheckpointMeta({ checkpointsDir, checkpointId: id });
    const targetPath = await resolveSafePath(meta.filePath, initWorkspaces, {
      allowRoot: false,
      followFinalSymlink: false,
      blockSensitive: true,
      intent: "write",
      ...(Array.isArray(ceilingWorkspaces) ? { ceilingWorkspaces } : {}),
    });
    const canon = process.platform === "win32" ? targetPath.toLowerCase() : targetPath;
    if (seenPaths.has(canon)) {
      throw new Error(`Duplicate target path in batch restore: ${targetPath}`);
    }
    seenPaths.add(canon);
    lockTargets.push(targetPath);
  }

  const cleanBatchId = typeof batchId === "string" && batchId.trim() ? batchId.trim().slice(0, 64) : "";

  return await withPathLocks(
    lockTargets,
    async () => {
      return await withDirLock(checkpointsDir, async () => {
        const live = assertRestoreNotReadonly(getLiveState);
        const effectiveWorkspaces = live?.workspaces ?? workspaces;
        const state = await loadDirStateUnlocked(checkpointsDir);
        const plans = [];
        for (const id of cleanIds) {
          plans.push(
            await prepareRestorePlanUnlocked({
              checkpointsDir,
              state,
              checkpointId: id,
              workspaces: effectiveWorkspaces,
              ceilingWorkspaces,
            })
          );
        }

        const dirKey = getDirKey(checkpointsDir);
        const safetyIds = [];
        try {
          for (const plan of plans) {
            const safetyId = await createSafetyCheckpointUnlocked({
              checkpointsDir,
              state,
              plan,
              toolName: "rollback_batch",
              pin: true,
            });
            safetyIds.push(safetyId);
          }

          const applied = [];
          const fileMeta = [];
          for (let i = 0; i < plans.length; i++) {
            const plan = plans[i];
            try {
              const appliedInfo = await applyRestorePlan(plan, {
                workspaces: effectiveWorkspaces,
                ceilingWorkspaces,
                getLiveState,
              });
              applied.push({ index: i, plan, appliedInfo });
              fileMeta.push({
                filePath: plan.targetPath,
                checkpointId: safetyIds[i] || "",
                restoredFrom: plan.entry.id,
                diff: appliedInfo.diff,
                actionDesc: appliedInfo.actionDesc,
              });
            } catch (applyErr) {
              const isApplyConflict = Boolean(applyErr?.conflict);
              const revertByIndex = new Map();
              let revertedCount = 0;
              let revertConflictCount = 0;
              let revertFailedCount = 0;

              for (let j = applied.length - 1; j >= 0; j--) {
                const { index: idx, plan: prev, appliedInfo } = applied[j];
                try {
                  const revRes = await revertAppliedRestorePlan(prev, appliedInfo);
                  if (revRes.status === "reverted") {
                    revertedCount++;
                    revertByIndex.set(idx, {
                      filePath: prev.targetPath,
                      checkpointId: safetyIds[idx] || "",
                      restoredFrom: prev.entry.id,
                      status: "reverted",
                      remainingModified: false,
                      diff: "",
                    });
                  } else {
                    revertConflictCount++;
                    revertByIndex.set(idx, {
                      filePath: prev.targetPath,
                      checkpointId: safetyIds[idx] || "",
                      restoredFrom: prev.entry.id,
                      status: "conflict",
                      remainingModified: true,
                      diff: appliedInfo.diff || "",
                      expectedSha256: revRes.expectedSha256,
                      currentSha256: revRes.currentSha256,
                      error: revRes.error,
                    });
                  }
                } catch (revErr) {
                  revertFailedCount++;
                  revertByIndex.set(idx, {
                    filePath: prev.targetPath,
                    checkpointId: safetyIds[idx] || "",
                    restoredFrom: prev.entry.id,
                    status: "revert_failed",
                    remainingModified: true,
                    diff: appliedInfo.diff || "",
                    error: revErr?.message || String(revErr),
                  });
                }
              }

              const perFileResults = plans.map((pItem, idx) => {
                if (revertByIndex.has(idx)) return revertByIndex.get(idx);
                if (idx === i) {
                  return {
                    filePath: pItem.targetPath,
                    checkpointId: safetyIds[idx] || "",
                    restoredFrom: pItem.entry.id,
                    status: isApplyConflict ? "conflict" : "apply_failed",
                    remainingModified: false,
                    ...(isApplyConflict
                      ? {
                          expectedSha256: applyErr.details?.expectedSha256 ?? null,
                          currentSha256: applyErr.details?.currentSha256 ?? null,
                        }
                      : {}),
                    error: applyErr?.message || String(applyErr),
                  };
                }
                return {
                  filePath: pItem.targetPath,
                  checkpointId: safetyIds[idx] || "",
                  restoredFrom: pItem.entry.id,
                  status: "not_applied",
                  remainingModified: false,
                };
              });

              const totalConflictCount = (isApplyConflict ? 1 : 0) + revertConflictCount;
              if (!isApplyConflict && revertConflictCount === 0 && revertFailedCount === 0) {
                const err = new Error(
                  `Batch restore failed at '${path.basename(plan.targetPath)}' (${applyErr?.message || String(applyErr)}); reverted ${applied.length} earlier file(s) so batch stays unchanged.`
                );
                err.meta = {
                  ...(cleanBatchId ? { batchId: cleanBatchId } : {}),
                  filePath: plan.targetPath,
                  checkpointId: safetyIds[i] || "",
                  rolledBack: true,
                  rollbackStatus: "reverted",
                  files: perFileResults,
                };
                throw err;
              }

              const remaining = perFileResults.filter((f) => f.remainingModified);
              const cleanRevert = remaining.length === 0 && revertConflictCount === 0 && revertFailedCount === 0;
              const rollbackStatus = cleanRevert
                ? "reverted"
                : revertConflictCount > 0 && revertedCount === 0 && revertFailedCount === 0
                  ? "conflict"
                  : revertedCount > 0 || (revertConflictCount > 0 && revertFailedCount > 0)
                    ? "partial"
                    : "failed";
              const primaryRemaining = remaining[0] || perFileResults[i];
              const remainingDiff = remaining.map((f) => f.diff).filter(Boolean).join("\n");
              const detailLines = perFileResults.map(
                (f) =>
                  `- ${f.filePath} [${f.status}] [from=${f.restoredFrom}] [undo=${f.checkpointId}]${f.error ? `: ${f.error}` : ""}`
              );
              return {
                ok: false,
                status: rollbackStatus,
                text:
                  `Batch restore failed at '${path.basename(plan.targetPath)}' (${applyErr?.message || String(applyErr)}); compensating revert status=${rollbackStatus} ` +
                  `(reverted=${revertedCount}, conflict=${totalConflictCount}, failed=${revertFailedCount}):\n${detailLines.join("\n")}`,
                meta: {
                  ...(cleanBatchId ? { batchId: cleanBatchId } : {}),
                  filePath: primaryRemaining.filePath || `${perFileResults.length} files`,
                  checkpointId: primaryRemaining.checkpointId || "",
                  diff: remainingDiff,
                  rolledBack: cleanRevert,
                  rollbackStatus,
                  summary: {
                    revertedCount,
                    conflictCount: totalConflictCount,
                    revertFailedCount,
                    applyFailedCount: isApplyConflict ? 0 : 1,
                    notAppliedCount: Math.max(0, plans.length - 1 - i),
                  },
                  files: perFileResults,
                },
              };
            }
          }

          const combinedDiff = fileMeta.map((f) => f.diff).filter(Boolean).join("\n");
          const lines = fileMeta.map((f) => `- ${f.filePath} (${f.actionDesc}) [undo=${f.checkpointId}]`);
          return {
            ok: true,
            text: `restored batch of ${fileMeta.length} file(s):\n${lines.join("\n")}`,
            meta: {
              ...(cleanBatchId ? { batchId: cleanBatchId } : {}),
              filePath: `${fileMeta.length} files`,
              diff: combinedDiff,
              checkpointId: fileMeta[0]?.checkpointId || "",
              files: fileMeta,
            },
          };
        } finally {
          for (const id of safetyIds) {
            removePinUnlocked(dirKey, id);
          }
        }
      });
    },
    { signal }
  );
}
