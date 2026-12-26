// Lightweight Workspace Filesystem Index + Bounded Text LRU (strict <= 8 MB cap):
// - Maintains incremental relative path index per enabled workspace root via recursive fs.watch.
// - Strictly ignores symlinks/junctions during fast indexing (callers verify symlink roots separately).
// - Caches small hot UTF-8 text files (<256KB) keyed by path + mtimeMs + size, invalidated immediately on watch events.
// - Auto-degrades cleanly on watch error / unsupported OS / oversized repos (>50k files).

import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";
import { IGNORE_DIRS, isSensitivePath } from "./sandbox.mjs";

const MAX_INDEX_FILES_PER_ROOT = 50000;
const MAX_TEXT_CACHE_BYTES = 6 * 1024 * 1024;
const MAX_SINGLE_CACHED_FILE_BYTES = 256 * 1024;
const REBUILD_DEBOUNCE_MS = 120;
const DIR_SCAN_CONCURRENCY = 8;

const BINARY_EXT_RE =
  /\.(?:png|jpe?g|gif|webp|ico|bmp|tiff?|avif|mp[34]|mov|avi|mkv|wav|flac|ogg|webm|woff2?|ttf|otf|eot|pdf|zip|gz|tgz|bz2|xz|7z|rar|exe|dll|so|dylib|bin|dat|db|sqlite3?|wasm|class|pyc|pyo|o|a|lib|obj|lockb)$/i;

class RootIndex {
  constructor(realRoot, manager) {
    this.realRoot = path.resolve(realRoot);
    this.manager = manager;
    this.files = new Set(); // normalized relative paths using "/"
    this.dirs = new Set(); // normalized relative directory paths using "/"
    this._cachedEntries = null;
    this._cachedTextEntries = null;
    this.dirMtimes = new Map(); // normalized rel dir ("." for root) -> mtimeMs
    this.watcher = null;
    this.ready = false;
    this.dirty = false;
    this.hasSymlinks = false;
    this.building = null;
    this.disabled = false;
    this.rebuildTimer = null;
  }

  async ensureBuilt() {
    if (this.disabled) return false;
    if (this.ready) return true;
    if (!this.building) {
      this.building = this._buildInternal().finally(() => {
        this.building = null;
      });
    }
    return await this.building;
  }

  async _buildInternal() {
    const collected = new Set();
    const collectedDirSet = new Set();
    const collectedDirs = new Map();
    let count = 0;
    let sawSymlink = false;
    const rootSt = await fsp.stat(this.realRoot).catch(() => null);
    if (rootSt) collectedDirs.set(".", rootSt.mtimeMs);

    const queue = [{ dir: this.realRoot, relBase: "" }];
    let qIdx = 0;

    const scanOneDir = async ({ dir, relBase }) => {
      if (this.disabled) return;
      let entries;
      try {
        entries = await fsp.readdir(dir, { withFileTypes: true });
      } catch {
        return;
      }
      for (const e of entries) {
        if (this.disabled) return;
        const name = e.name;
        if (e.isSymbolicLink() || (!e.isDirectory() && !e.isFile())) {
          sawSymlink = true;
          continue;
        }
        if (e.isDirectory()) {
          if (IGNORE_DIRS.has(name) || name === ".git") continue;
          const nextRel = relBase ? `${relBase}/${name}` : name;
          const fullSub = path.join(dir, name);
          const subSt = await fsp.stat(fullSub).catch(() => null);
          if (subSt) collectedDirs.set(nextRel, subSt.mtimeMs);
          collectedDirSet.add(nextRel);
          queue.push({ dir: fullSub, relBase: nextRel });
          continue;
        }
        if (e.isFile()) {
          const rel = relBase ? `${relBase}/${name}` : name;
          if (isSensitivePath(rel) || isSensitivePath(path.join(dir, name))) continue;
          collected.add(rel);
          count++;
          if (count > MAX_INDEX_FILES_PER_ROOT) {
            this.disable("file_limit_exceeded");
            return;
          }
        }
      }
    };

    try {
      while (qIdx < queue.length && !this.disabled) {
        const batchEnd = Math.min(queue.length, qIdx + DIR_SCAN_CONCURRENCY);
        const batch = queue.slice(qIdx, batchEnd);
        qIdx = batchEnd;
        await Promise.all(batch.map((item) => scanOneDir(item)));
      }
      if (this.disabled) return false;
      this.files = collected;
      this.dirs = collectedDirSet;
      this._cachedEntries = null;
      this._cachedTextEntries = null;
      this.dirMtimes = collectedDirs;
      this.hasSymlinks = sawSymlink;
      this.dirty = false;
      this.ready = true;
      this._startWatcher();
      return true;
    } catch {
      this.disable("scan_failed");
      return false;
    }
  }

  _recordParentDirs(rel) {
    let slash = rel.indexOf("/");
    while (slash > 0) {
      this.dirs.add(rel.slice(0, slash));
      slash = rel.indexOf("/", slash + 1);
    }
  }

  _deleteRelPath(rel) {
    if (this.files.delete(rel)) {
      this._cachedEntries = null;
      this._cachedTextEntries = null;
      return;
    }
    if (!this.dirs.has(rel)) return;
    this.dirs.delete(rel);
    this.dirMtimes.delete(rel);
    const prefix = `${rel}/`;
    for (const d of this.dirs) {
      if (d.startsWith(prefix)) {
        this.dirs.delete(d);
        this.dirMtimes.delete(d);
      }
    }
    for (const f of this.files) {
      if (f.startsWith(prefix)) {
        this.files.delete(f);
        this._cachedEntries = null;
        this._cachedTextEntries = null;
      }
    }
  }

  _startWatcher() {
    if (this.watcher || this.disabled) return;
    try {
      this.watcher = fs.watch(this.realRoot, { recursive: true }, (eventType, filename) => {
        if (this.disabled) return;
        const raw = filename ? String(filename) : "";
        if (!raw) {
          this._scheduleRebuild();
          return;
        }
        const rel = raw.replace(/\\/g, "/").replace(/^\.?\//, "");
        if (!rel) return;

        // Ignore hidden VCS / build directories cleanly
        const topSeg = rel.split("/")[0];
        if (IGNORE_DIRS.has(topSeg) || topSeg === ".git") return;

        const full = path.join(this.realRoot, rel);
        this.manager.invalidateFile(full);

        if (eventType === "change") {
          return;
        }

        // Handle create/delete/rename asynchronously without throwing
        fsp.lstat(full).then(
          (st) => {
            if (st.isSymbolicLink() || (!st.isDirectory() && !st.isFile())) {
              this.hasSymlinks = true;
              return;
            }
            if (st.isDirectory()) {
              // Directory created or renamed: debounce lightweight rescan
              this._scheduleRebuild();
              return;
            }
            if (st.isFile() && !isSensitivePath(rel) && !isSensitivePath(full)) {
              if (this.files.size < MAX_INDEX_FILES_PER_ROOT) {
                if (!this.files.has(rel)) {
                  this.files.add(rel);
                  this._recordParentDirs(rel);
                  this._cachedEntries = null;
                  this._cachedTextEntries = null;
                }
              } else {
                this.disable("file_limit_exceeded");
              }
            }
          },
          () => {
            this._deleteRelPath(rel);
          }
        );
      });

      this.watcher.on("error", () => {
        this.disable("watch_error");
      });
      this.watcher.unref?.();
    } catch {
      // e.g. Linux recursive fs.watch unsupported on older kernels -> auto-degrade cleanly
      this.disable("watch_unsupported");
    }
  }

  _scheduleRebuild() {
    if (this.disabled) return;
    if (this.rebuildTimer) clearTimeout(this.rebuildTimer);
    this.rebuildTimer = setTimeout(() => {
      this.rebuildTimer = null;
      this.ready = false;
      this.ensureBuilt().catch(() => {});
    }, REBUILD_DEBOUNCE_MS);
    this.rebuildTimer.unref?.();
  }

  getEntries() {
    if (this._cachedEntries) return this._cachedEntries;
    const isWin = process.platform === "win32";
    const list = new Array(this.files.size);
    const textList = [];
    let idx = 0;
    for (const rel of this.files) {
      const slashIdx = rel.lastIndexOf("/");
      const baseName = slashIdx >= 0 ? rel.slice(slashIdx + 1) : rel;
      const fullPath = path.join(this.realRoot, rel);
      const lruKey = isWin ? fullPath.toLowerCase() : fullPath;
      const isBinary = BINARY_EXT_RE.test(baseName);
      const entry = {
        rel,
        baseName,
        fullPath,
        lruKey,
        isBinary,
        hotText: null,
      };
      list[idx++] = entry;
      if (!isBinary) textList.push(entry);
    }
    this._cachedEntries = list;
    this._cachedTextEntries = textList;
    return list;
  }

  getTextEntries() {
    if (!this._cachedEntries) this.getEntries();
    return this._cachedTextEntries;
  }

  disable(_reason) {
    this.disabled = true;
    this.ready = false;
    this.files.clear();
    this.dirs.clear();
    this.dirMtimes.clear();
    if (this._cachedEntries) {
      for (const e of this._cachedEntries) e.hotText = null;
    }
    this._cachedEntries = null;
    this._cachedTextEntries = null;
    if (this.rebuildTimer) {
      clearTimeout(this.rebuildTimer);
      this.rebuildTimer = null;
    }
    if (this.watcher) {
      try {
        this.watcher.close();
      } catch {}
      this.watcher = null;
    }
  }
}

export class WorkspaceFsIndexManager {
  constructor() {
    this.roots = new Map(); // realRoot -> RootIndex
    this.textLru = new Map(); // normalized path -> { mtimeMs, size, bytes, text, entryRef }
    this.cachedBytes = 0;
  }

  _normKey(filePath) {
    const resolved = path.resolve(filePath);
    return process.platform === "win32" ? resolved.toLowerCase() : resolved;
  }

  _matchRoot(realRoots, startPath) {
    const resolvedStart = path.resolve(startPath);
    let matchedRoot = null;
    let relSub = ".";
    for (const root of realRoots) {
      const rResolved = path.resolve(root);
      const rel = path.relative(rResolved, resolvedStart);
      if (rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel))) {
        matchedRoot = rResolved;
        relSub = rel ? rel.replace(/\\/g, "/") : ".";
        break;
      }
    }
    return { matchedRoot, relSub };
  }

  getReadyIndexedFilesForSubpath(realRoots, startPath, currentStartMtimeMs = null) {
    const { matchedRoot, relSub } = this._matchRoot(realRoots, startPath);
    if (!matchedRoot) return null;
    const idx = this.roots.get(this._normKey(matchedRoot));
    if (!idx || !idx.ready || idx.disabled || idx.hasSymlinks || idx.dirty) return null;
    if (currentStartMtimeMs !== null && idx.dirMtimes.get(relSub) !== currentStartMtimeMs) return null;
    return { realRoot: matchedRoot, relSub, files: idx.files, entries: idx.getEntries(), textEntries: idx.getTextEntries() };
  }

  async getIndexedFilesForSubpath(realRoots, startPath, currentStartMtimeMs = null) {
    const { matchedRoot, relSub } = this._matchRoot(realRoots, startPath);
    if (!matchedRoot) return null;

    const key = this._normKey(matchedRoot);
    let idx = this.roots.get(key);
    if (!idx) {
      idx = new RootIndex(matchedRoot, this);
      this.roots.set(key, idx);
    }
    if (idx.ready && (idx.dirty || (currentStartMtimeMs !== null && idx.dirMtimes.get(relSub) !== currentStartMtimeMs))) {
      idx.ready = false;
    }
    const ok = idx.ready ? true : await idx.ensureBuilt();
    if (!ok || idx.disabled || idx.hasSymlinks) return null;
    return { realRoot: matchedRoot, relSub, files: idx.files, entries: idx.getEntries(), textEntries: idx.getTextEntries() };
  }

  markAllDirty() {
    for (const idx of this.roots.values()) {
      idx.dirty = true;
      idx._cachedEntries = null;
      idx._cachedTextEntries = null;
    }
    this._clearText();
  }

  _clearText() {
    for (const { entryRef } of this.textLru.values()) {
      if (entryRef) entryRef.hotText = null;
    }
    this.textLru.clear();
    this.cachedBytes = 0;
  }

  getCachedTextByKey(lruKey) {
    const entry = this.textLru.get(lruKey);
    if (!entry) return null;
    this.textLru.delete(lruKey);
    this.textLru.set(lruKey, entry);
    return entry.text;
  }

  putCachedTextByKey(lruKey, text, entryRef = null) {
    if (typeof text !== "string") return;
    const bytes = Buffer.byteLength(text, "utf-8");
    if (bytes > MAX_SINGLE_CACHED_FILE_BYTES) return;
    const existing = this.textLru.get(lruKey);
    const ref = entryRef || existing?.entryRef || null;
    if (existing) {
      if (existing.entryRef && existing.entryRef !== ref) existing.entryRef.hotText = null;
      this.cachedBytes -= existing.bytes;
      this.textLru.delete(lruKey);
    }
    while (this.cachedBytes + bytes > MAX_TEXT_CACHE_BYTES && this.textLru.size > 0) {
      const oldestKey = this.textLru.keys().next().value;
      const oldest = this.textLru.get(oldestKey);
      if (oldest.entryRef) oldest.entryRef.hotText = null;
      this.cachedBytes -= oldest.bytes;
      this.textLru.delete(oldestKey);
    }
    if (ref) ref.hotText = text;
    this.textLru.set(lruKey, { bytes, text, entryRef: ref });
    this.cachedBytes += bytes;
  }

  getCachedTextDirect(filePath) {
    return this.getCachedTextByKey(this._normKey(filePath));
  }

  putCachedTextDirect(filePath, text) {
    this.putCachedTextByKey(this._normKey(filePath), text);
  }

  notifyWrite(filePath) {
    this.invalidateFile(filePath);
    const resolved = path.resolve(filePath);
    for (const idx of this.roots.values()) {
      const rel = path.relative(idx.realRoot, resolved);
      if (rel && !rel.startsWith("..") && !path.isAbsolute(rel)) {
        const normRel = rel.replace(/\\/g, "/");
        if (!isSensitivePath(normRel) && !isSensitivePath(resolved) && idx.files.size < MAX_INDEX_FILES_PER_ROOT) {
          if (!idx.files.has(normRel)) {
            idx.files.add(normRel);
            idx._recordParentDirs(normRel);
            idx._cachedEntries = null;
            idx._cachedTextEntries = null;
          }
        }
      }
    }
  }

  notifyDelete(filePath) {
    this.invalidateFile(filePath);
    const resolved = path.resolve(filePath);
    for (const idx of this.roots.values()) {
      const rel = path.relative(idx.realRoot, resolved);
      if (rel && !rel.startsWith("..") && !path.isAbsolute(rel)) {
        idx._deleteRelPath(rel.replace(/\\/g, "/"));
      }
    }
  }

  invalidateFile(filePath) {
    const key = this._normKey(filePath);
    const existing = this.textLru.get(key);
    if (existing) {
      if (existing.entryRef) existing.entryRef.hotText = null;
      this.cachedBytes -= existing.bytes;
      this.textLru.delete(key);
    }
  }

  syncRoots(realRoots = []) {
    const keep = new Set(realRoots.map((r) => this._normKey(r)));
    const prefixes = [...keep].map(root => path.join(root, path.sep));
    // Direct reads may cache text even when no index was built.
    for (const key of this.textLru.keys()) {
      if (!prefixes.some(prefix => key.startsWith(prefix))) this.invalidateFile(key);
    }
    for (const [key, idx] of this.roots.entries()) {
      if (!keep.has(key)) {
        idx.disable("detached");
        this.roots.delete(key);
      }
    }
  }

  stopAll() {
    for (const idx of this.roots.values()) {
      idx.disable("detached");
    }
    this.roots.clear();
    this._clearText();
  }
}

export const fsIndexManager = new WorkspaceFsIndexManager();
