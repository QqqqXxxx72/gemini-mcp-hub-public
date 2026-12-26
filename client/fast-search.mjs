// OS-native file index acceleration for find_files (Windows Everything / macOS Spotlight).
// Every raw candidate path is strictly validated against realRoots, IGNORE_DIRS, isSensitivePath,
// stat.isFile(), and matchPath before returning to callers.

import { execFile } from "node:child_process";
import crypto from "node:crypto";
import fsSync from "node:fs";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import { buildSafeChildEnv } from "./proc-util.mjs";
import { IGNORE_DIRS, isRealPathInsideRoots, isSensitivePath } from "./sandbox.mjs";

const execFileAsync = promisify(execFile);

const PROBE_NEG_TTL_MS = 60_000;
const EXEC_TIMEOUT_MS = 2500;
const EXEC_MAX_BUFFER = 8 * 1024 * 1024;
const HTTP_TIMEOUT_MS = 2000;
const IPC_COMPILE_TIMEOUT_MS = 15_000;

const PUSH_DOWN_SKIP_DIRS = ["node_modules", ".git", ".venv", "__pycache__"];

export const EVERYTHING_IPC_CS = String.raw`using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

public static class EverythingIpcHelper {
    const uint WM_USER = 0x0400;
    const uint WM_COPYDATA = 0x004A;
    const uint EVERYTHING_IPC_COPYDATAQUERYW = 2;
    const uint EVERYTHING_IPC_IS_DB_LOADED = 401;
    const uint EVERYTHING_IPC_FOLDER = 0x00000001;

    [StructLayout(LayoutKind.Sequential)]
    struct COPYDATASTRUCT {
        public IntPtr dwData;
        public int cbData;
        public IntPtr lpData;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct MSG {
        public IntPtr hwnd;
        public uint message;
        public IntPtr wParam;
        public IntPtr lParam;
        public uint time;
        public int ptX;
        public int ptY;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct WNDCLASS {
        public uint style;
        public WndProc lpfnWndProc;
        public int cbClsExtra;
        public int cbWndExtra;
        public IntPtr hInstance;
        public IntPtr hIcon;
        public IntPtr hCursor;
        public IntPtr hbrBackground;
        public string lpszMenuName;
        public string lpszClassName;
    }

    delegate IntPtr WndProc(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    static extern IntPtr FindWindow(string lpClassName, string lpWindowName);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    static extern ushort RegisterClass(ref WNDCLASS lpWndClass);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    static extern IntPtr CreateWindowEx(int exStyle, string cls, string title, int style, int x, int y, int w, int h, IntPtr parent, IntPtr menu, IntPtr inst, IntPtr param);

    [DllImport("user32.dll")]
    static extern bool DestroyWindow(IntPtr hWnd);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    static extern IntPtr DefWindowProc(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    static extern IntPtr SendMessage(IntPtr hWnd, uint Msg, IntPtr wParam, IntPtr lParam);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    static extern IntPtr SendMessage(IntPtr hWnd, uint Msg, IntPtr wParam, ref COPYDATASTRUCT lParam);

    [DllImport("user32.dll")]
    static extern bool ChangeWindowMessageFilterEx(IntPtr hWnd, uint msg, uint action, IntPtr changeInfo);

    [DllImport("user32.dll")]
    static extern bool PeekMessage(out MSG lpMsg, IntPtr hWnd, uint wMsgFilterMin, uint wMsgFilterMax, uint wRemoveMsg);

    [DllImport("user32.dll")]
    static extern bool TranslateMessage(ref MSG lpMsg);

    [DllImport("user32.dll")]
    static extern IntPtr DispatchMessage(ref MSG lpMsg);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    static extern IntPtr GetModuleHandle(string lpModuleName);

    static readonly List<string> _paths = new List<string>();
    static bool _done = false;
    static WndProc _procRef;

    static IntPtr MyWndProc(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam) {
        if (msg == WM_COPYDATA) {
            var cds = Marshal.PtrToStructure<COPYDATASTRUCT>(lParam);
            if (cds.lpData != IntPtr.Zero && cds.cbData >= 28) {
                int numItems = Marshal.ReadInt32(cds.lpData, 20);
                for (int i = 0; i < numItems; i++) {
                    int itemOff = 28 + i * 12;
                    if (itemOff + 12 > cds.cbData) break;
                    uint flags = (uint)Marshal.ReadInt32(cds.lpData, itemOff);
                    if ((flags & EVERYTHING_IPC_FOLDER) != 0) continue;
                    int fnOff = Marshal.ReadInt32(cds.lpData, itemOff + 4);
                    int pathOff = Marshal.ReadInt32(cds.lpData, itemOff + 8);
                    if (fnOff < 0 || fnOff >= cds.cbData || pathOff < 0 || pathOff >= cds.cbData) continue;
                    string dir = Marshal.PtrToStringUni(IntPtr.Add(cds.lpData, pathOff)) ?? "";
                    string name = Marshal.PtrToStringUni(IntPtr.Add(cds.lpData, fnOff)) ?? "";
                    if (name.Length > 0) {
                        _paths.Add(dir.Length > 0 ? System.IO.Path.Combine(dir, name) : name);
                    }
                }
            }
            _done = true;
            return (IntPtr)1;
        }
        return DefWindowProc(hWnd, msg, wParam, lParam);
    }

    static string EscapeJson(string s) {
        var sb = new StringBuilder(s.Length + 8);
        foreach (char c in s) {
            if (c == '\\') sb.Append("\\\\");
            else if (c == '"') sb.Append("\\\"");
            else if (c == '\r') sb.Append("\\r");
            else if (c == '\n') sb.Append("\\n");
            else if (c == '\t') sb.Append("\\t");
            else if (c < 0x20) sb.AppendFormat("\\u{0:x4}", (int)c);
            else sb.Append(c);
        }
        return sb.ToString();
    }

    public static int Main(string[] args) {
        Console.OutputEncoding = Encoding.UTF8;
        if (args.Length < 1) return 1;
        string search = args[0];
        int maxResults = 300;
        if (args.Length >= 2) int.TryParse(args[1], out maxResults);
        if (maxResults < 1) maxResults = 1;
        if (maxResults > 2000) maxResults = 2000;

        IntPtr target = FindWindow("EVERYTHING_TASKBAR_NOTIFICATION", null);
        if (target == IntPtr.Zero) return 2;
        IntPtr loaded = SendMessage(target, WM_USER, (IntPtr)EVERYTHING_IPC_IS_DB_LOADED, IntPtr.Zero);
        if (loaded == IntPtr.Zero) return 3;

        string clsName = "GeminiMcpEverythingIpc_" + Guid.NewGuid().ToString("N");
        _procRef = MyWndProc;
        var wc = new WNDCLASS {
            lpfnWndProc = _procRef,
            hInstance = GetModuleHandle(null),
            lpszClassName = clsName
        };
        RegisterClass(ref wc);
        IntPtr hwnd = CreateWindowEx(0, clsName, "", 0, 0, 0, 0, 0, IntPtr.Zero, IntPtr.Zero, wc.hInstance, IntPtr.Zero);
        if (hwnd == IntPtr.Zero) return 4;
        try {
            try { ChangeWindowMessageFilterEx(hwnd, WM_COPYDATA, 1, IntPtr.Zero); } catch { }
            byte[] searchBytes = Encoding.Unicode.GetBytes(search + "\0");
            int headerLen = 20;
            byte[] buf = new byte[headerLen + searchBytes.Length];
            BitConverter.GetBytes((uint)hwnd.ToInt64()).CopyTo(buf, 0);
            BitConverter.GetBytes((uint)1).CopyTo(buf, 4);
            BitConverter.GetBytes((uint)0).CopyTo(buf, 8);
            BitConverter.GetBytes((uint)0).CopyTo(buf, 12);
            BitConverter.GetBytes((uint)maxResults).CopyTo(buf, 16);
            searchBytes.CopyTo(buf, headerLen);

            IntPtr ptr = Marshal.AllocHGlobal(buf.Length);
            try {
                Marshal.Copy(buf, 0, ptr, buf.Length);
                var cds = new COPYDATASTRUCT {
                    dwData = (IntPtr)EVERYTHING_IPC_COPYDATAQUERYW,
                    cbData = buf.Length,
                    lpData = ptr
                };
                SendMessage(target, WM_COPYDATA, hwnd, ref cds);
            } finally {
                Marshal.FreeHGlobal(ptr);
            }

            var sw = System.Diagnostics.Stopwatch.StartNew();
            while (!_done && sw.ElapsedMilliseconds < 2000) {
                MSG msg;
                while (PeekMessage(out msg, hwnd, 0, 0, 1)) {
                    TranslateMessage(ref msg);
                    DispatchMessage(ref msg);
                }
                if (!_done) System.Threading.Thread.Sleep(5);
            }
            if (!_done) return 5;
            var sb = new StringBuilder();
            sb.Append("[");
            for (int i = 0; i < _paths.Count; i++) {
                if (i > 0) sb.Append(",");
                sb.Append("\"").Append(EscapeJson(_paths[i])).Append("\"");
            }
            sb.Append("]");
            Console.Write(sb.ToString());
            return 0;
        } finally {
            DestroyWindow(hwnd);
        }
    }
}
`;

const EVERYTHING_IPC_HASH = crypto.createHash("sha256").update(EVERYTHING_IPC_CS).digest("hex").slice(0, 12);

let _testRunner = null;
let _esCache = { checkedAt: 0, path: null };
let _httpFailUntil = 0;
let _ipcProcCache = { checkedAt: 0, running: false };
let _ipcExeCache = { path: null, failUntil: 0 };
let _ipcFailUntil = 0;
let _mdfindCache = { checkedAt: 0, path: null };
let _lastActiveBackend = null;
let _lastNativeNote = "";

export function setNativeSearchRunnerForTest(fn) {
  _testRunner = typeof fn === "function" ? fn : null;
}

export function resetNativeSearchCachesForTest() {
  _esCache = { checkedAt: 0, path: null };
  _httpFailUntil = 0;
  _ipcProcCache = { checkedAt: 0, running: false };
  _ipcExeCache = { path: null, failUntil: 0 };
  _ipcFailUntil = 0;
  _mdfindCache = { checkedAt: 0, path: null };
  _lastActiveBackend = null;
  _lastNativeNote = "";
}

function isNativeSearchDisabled() {
  return process.env.GEMINI_MCP_DISABLE_NATIVE_SEARCH === "1";
}

function isInsideTmpDir(targetPath) {
  const isWin = process.platform === "win32";
  const resolved = path.resolve(String(targetPath || ""));
  const tmpRoots = [os.tmpdir()];
  if (process.env.TMPDIR) tmpRoots.push(process.env.TMPDIR);
  if (process.env.TEMP) tmpRoots.push(process.env.TEMP);
  for (const r of tmpRoots) {
    if (!r) continue;
    const base = path.resolve(r);
    const normBase = isWin ? base.toLowerCase() : base;
    const normTarget = isWin ? resolved.toLowerCase() : resolved;
    const sep = isWin ? "\\" : path.sep;
    if (normTarget === normBase || normTarget.startsWith(normBase.endsWith(sep) ? normBase : `${normBase}${sep}`)) {
      return true;
    }
  }
  return false;
}

function extractBasenamePattern(rawPattern) {
  const normalized = String(rawPattern || "").replace(/\\/g, "/").trim().replace(/\*{3,}/g, "**");
  if (!normalized) return "";
  const hasSlash = normalized.includes("/");
  const base = hasSlash ? normalized.slice(normalized.lastIndexOf("/") + 1) : normalized;
  return base;
}

export function buildSpotlightQuery(pattern) {
  const base = extractBasenamePattern(pattern);
  const escape = (s) => s.replace(/\\/g, "\\\\").replace(/'/g, "\\'");
  if (!base || base === "*" || base === "**") {
    return "kMDItemFSName == '*'";
  }
  if (base.includes("*") || base.includes("?")) {
    return `kMDItemFSName == '${escape(base)}'cd`;
  }
  return `kMDItemFSName == '*${escape(base)}*'cd`;
}

function extractStaticDirPrefix(rawPattern) {
  const normalized = String(rawPattern || "").replace(/\\/g, "/").trim().replace(/\*{3,}/g, "**");
  if (!normalized || (!normalized.includes("*") && !normalized.includes("?")) || !normalized.includes("/")) {
    return [];
  }
  const stripped = normalized.replace(/^(?:\.\/|\/)+/, "");
  const parts = stripped.split("/");
  const prefix = [];
  for (let i = 0; i < parts.length - 1; i++) {
    const seg = parts[i];
    if (!seg || seg === "." || seg === ".." || seg.includes("*") || seg.includes("?")) break;
    prefix.push(seg);
  }
  return prefix;
}

function resolvePushdownStartPath(startPath, pattern) {
  const prefix = extractStaticDirPrefix(pattern);
  if (prefix.length === 0) return startPath;
  const candidate = path.join(startPath, ...prefix);
  try {
    if (fsSync.statSync(candidate).isDirectory()) return candidate;
  } catch {}
  return startPath;
}

export function buildEverythingQuery(startPath, pattern, { includePath = true } = {}) {
  const parts = [];
  if (includePath && startPath) {
    const prefix = extractStaticDirPrefix(pattern);
    const effectivePath = prefix.length ? path.join(startPath, ...prefix) : startPath;
    const cleanPath = String(effectivePath).replace(/"/g, "");
    if (cleanPath) parts.push(`path:"${cleanPath}"`);
  }
  parts.push("file:");
  const base = extractBasenamePattern(pattern);
  if (base && base !== "*" && base !== "**") {
    const cleanBase = base.replace(/"/g, "").replace(/\*\*/g, "*");
    if (cleanBase && cleanBase !== "*") {
      parts.push(cleanBase.includes(" ") ? `"${cleanBase}"` : cleanBase);
    }
  }
  for (const dir of PUSH_DOWN_SKIP_DIRS) {
    parts.push(`!\\${dir}\\`);
  }
  return parts.join(" ");
}

function resolveEsExe() {
  const now = Date.now();
  if (_esCache.checkedAt > 0 && now - _esCache.checkedAt < PROBE_NEG_TTL_MS && !_esCache.path) {
    return null;
  }
  if (_esCache.path && fsSync.existsSync(_esCache.path)) {
    return _esCache.path;
  }

  const candidates = [];
  if (process.env.GEMINI_MCP_ES_PATH) {
    candidates.push(process.env.GEMINI_MCP_ES_PATH.trim());
  }
  const pathEnv = process.env.PATH || "";
  for (const dir of pathEnv.split(path.delimiter)) {
    if (dir) candidates.push(path.join(dir, "es.exe"));
  }
  candidates.push(
    "C:\\Program Files\\Everything\\es.exe",
    "C:\\Program Files (x86)\\Everything\\es.exe"
  );
  if (process.env.LOCALAPPDATA) {
    candidates.push(path.join(process.env.LOCALAPPDATA, "Everything", "es.exe"));
  }

  for (const c of candidates) {
    try {
      if (c && fsSync.statSync(c).isFile()) {
        _esCache = { checkedAt: now, path: c };
        return c;
      }
    } catch {}
  }
  _esCache = { checkedAt: now, path: null };
  return null;
}

function resolveMdfind() {
  const now = Date.now();
  if (_mdfindCache.checkedAt > 0 && now - _mdfindCache.checkedAt < PROBE_NEG_TTL_MS && !_mdfindCache.path) {
    return null;
  }
  if (_mdfindCache.path) return _mdfindCache.path;
  const candidate = "/usr/bin/mdfind";
  try {
    if (fsSync.statSync(candidate).isFile()) {
      _mdfindCache = { checkedAt: now, path: candidate };
      return candidate;
    }
  } catch {}
  _mdfindCache = { checkedAt: now, path: null };
  return null;
}

function findDotnetCsc() {
  const sysRoot = process.env.SystemRoot || process.env.SYSTEMROOT || "C:\\Windows";
  const candidates = [
    path.join(sysRoot, "Microsoft.NET", "Framework64", "v4.0.30319", "csc.exe"),
    path.join(sysRoot, "Microsoft.NET", "Framework", "v4.0.30319", "csc.exe"),
  ];
  for (const c of candidates) {
    try {
      if (fsSync.statSync(c).isFile()) return c;
    } catch {}
  }
  return null;
}

async function isEverythingProcessRunning(signal) {
  const now = Date.now();
  if (_ipcProcCache.checkedAt > 0 && now - _ipcProcCache.checkedAt < PROBE_NEG_TTL_MS) {
    return _ipcProcCache.running;
  }
  const probeImage = async (imageName) => {
    const { stdout } = await execFileAsync(
      "tasklist",
      ["/FI", `IMAGENAME eq ${imageName}`, "/NH"],
      {
        timeout: 1500,
        windowsHide: true,
        env: buildSafeChildEnv(),
        ...(signal ? { signal } : {}),
      }
    );
    return String(stdout || "").toLowerCase().includes(imageName.toLowerCase());
  };
  try {
    const running = (await probeImage("Everything.exe")) || (await probeImage("Everything64.exe"));
    _ipcProcCache = { checkedAt: now, running };
    return running;
  } catch {
    _ipcProcCache = { checkedAt: now, running: false };
    return false;
  }
}

export async function compileEverythingIpcHelperForTest(outDir, signal = null) {
  const csc = findDotnetCsc();
  if (!csc) return { ok: false, skipped: true, reason: "csc.exe not found" };
  const targetDir = path.resolve(outDir);
  const exePath = path.join(targetDir, `everything-ipc-${EVERYTHING_IPC_HASH}.exe`);
  const srcPath = path.join(targetDir, `everything-ipc-${EVERYTHING_IPC_HASH}.cs`);
  await fs.mkdir(targetDir, { recursive: true });
  await fs.writeFile(srcPath, EVERYTHING_IPC_CS, "utf-8");
  try {
    await execFileAsync(
      csc,
      ["/nologo", "/optimize+", "/target:exe", `/out:${exePath}`, srcPath],
      {
        timeout: IPC_COMPILE_TIMEOUT_MS,
        windowsHide: true,
        env: buildSafeChildEnv(),
        ...(signal ? { signal } : {}),
      }
    );
    return { ok: fsSync.existsSync(exePath), exePath };
  } finally {
    await fs.unlink(srcPath).catch(() => {});
  }
}

async function ensureIpcHelperExe(stateDir, signal) {
  if (_ipcExeCache.path && fsSync.existsSync(_ipcExeCache.path)) {
    return _ipcExeCache.path;
  }
  if (_ipcExeCache.failUntil > Date.now()) {
    return null;
  }
  const csc = findDotnetCsc();
  if (!csc) {
    _ipcExeCache = { path: null, failUntil: Date.now() + PROBE_NEG_TTL_MS };
    return null;
  }
  const baseDir = stateDir || path.join(os.homedir(), ".gemini-mcp-hub");
  const binDir = path.join(baseDir, "bin");
  const exePath = path.join(binDir, `everything-ipc-${EVERYTHING_IPC_HASH}.exe`);
  if (fsSync.existsSync(exePath)) {
    _ipcExeCache = { path: exePath, failUntil: 0 };
    return exePath;
  }
  const srcPath = path.join(binDir, `everything-ipc-${EVERYTHING_IPC_HASH}.cs`);
  try {
    await fs.mkdir(binDir, { recursive: true });
    await fs.writeFile(srcPath, EVERYTHING_IPC_CS, "utf-8");
    await execFileAsync(
      csc,
      ["/nologo", "/optimize+", "/target:exe", `/out:${exePath}`, srcPath],
      {
        timeout: IPC_COMPILE_TIMEOUT_MS,
        windowsHide: true,
        env: buildSafeChildEnv(),
        ...(signal ? { signal } : {}),
      }
    );
    await fs.unlink(srcPath).catch(() => {});
    if (fsSync.existsSync(exePath)) {
      _ipcExeCache = { path: exePath, failUntil: 0 };
      return exePath;
    }
  } catch {
    await fs.unlink(srcPath).catch(() => {});
  }
  _ipcExeCache = { path: null, failUntil: Date.now() + PROBE_NEG_TTL_MS };
  return null;
}

async function runEverythingEs({ startPath, pattern, fetchLimit, signal }) {
  const esExe = resolveEsExe();
  if (!esExe) return null;
  const searchStartPath = resolvePushdownStartPath(startPath, pattern);
  const base = extractBasenamePattern(pattern);
  const args = ["-n", String(fetchLimit), "-path", searchStartPath, "file:"];
  if (base && base !== "*" && base !== "**") {
    const cleanBase = base.replace(/\*\*/g, "*");
    if (cleanBase && cleanBase !== "*") args.push(cleanBase);
  }
  for (const dir of PUSH_DOWN_SKIP_DIRS) {
    args.push(`!\\${dir}\\`);
  }
  try {
    const { stdout } = await execFileAsync(esExe, args, {
      timeout: EXEC_TIMEOUT_MS,
      maxBuffer: EXEC_MAX_BUFFER,
      windowsHide: true,
      env: buildSafeChildEnv(),
      ...(signal ? { signal } : {}),
    });
    const lines = String(stdout || "")
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean);
    return { backend: "everything_es", paths: lines };
  } catch {
    _esCache = { checkedAt: Date.now(), path: null };
    return null;
  }
}

async function runEverythingHttp({ startPath, pattern, fetchLimit, signal }) {
  const rawBase = (process.env.GEMINI_MCP_EVERYTHING_HTTP_URL || "").trim().replace(/\/+$/, "");
  if (!rawBase) return null;
  if (_httpFailUntil > Date.now()) return null;
  let parsedUrl;
  try {
    parsedUrl = new URL(rawBase);
    if (parsedUrl.protocol !== "http:" && parsedUrl.protocol !== "https:") return null;
  } catch {
    return null;
  }
  const query = buildEverythingQuery(startPath, pattern, { includePath: true });
  const reqUrl = `${rawBase}/?search=${encodeURIComponent(query)}&j=1&path_column=1&count=${fetchLimit}`;
  try {
    const timeoutSig = AbortSignal.timeout(HTTP_TIMEOUT_MS);
    const mergedSig = signal ? AbortSignal.any([signal, timeoutSig]) : timeoutSig;
    const res = await fetch(reqUrl, { signal: mergedSig });
    if (!res.ok) {
      _httpFailUntil = Date.now() + PROBE_NEG_TTL_MS;
      return null;
    }
    const data = await res.json();
    if (!data || typeof data !== "object" || !Array.isArray(data.results)) {
      _httpFailUntil = Date.now() + PROBE_NEG_TTL_MS;
      return null;
    }
    const paths = [];
    for (const r of data.results) {
      if (!r || r.type !== "file" || typeof r.name !== "string") continue;
      if (typeof r.path === "string" && r.path) {
        paths.push(path.join(r.path, r.name));
      }
    }
    return { backend: "everything_http", paths };
  } catch {
    _httpFailUntil = Date.now() + PROBE_NEG_TTL_MS;
    return null;
  }
}

async function runEverythingIpc({ startPath, pattern, fetchLimit, signal, stateDir }) {
  if (_ipcFailUntil > Date.now()) return null;
  const running = await isEverythingProcessRunning(signal);
  if (!running) return null;
  const exe = await ensureIpcHelperExe(stateDir, signal);
  if (!exe) return null;
  const query = buildEverythingQuery(startPath, pattern, { includePath: true });
  try {
    const { stdout } = await execFileAsync(exe, [query, String(fetchLimit)], {
      timeout: EXEC_TIMEOUT_MS,
      maxBuffer: EXEC_MAX_BUFFER,
      windowsHide: true,
      env: buildSafeChildEnv(),
      ...(signal ? { signal } : {}),
    });
    const parsed = JSON.parse(String(stdout || "[]"));
    if (!Array.isArray(parsed)) return null;
    _ipcFailUntil = 0;
    return {
      backend: "everything_ipc",
      paths: parsed.filter((p) => typeof p === "string" && p.trim()),
    };
  } catch (err) {
    const code = typeof err?.code === "number" ? err.code : -1;
    _ipcFailUntil = Date.now() + PROBE_NEG_TTL_MS;
    if (code === 3) {
      _lastNativeNote = "Everything IPC unavailable (database not loaded or Everything Lite disables IPC; use Standard edition)";
    } else if (code === 5) {
      _lastNativeNote = "Everything IPC timed out (Everything Lite disables IPC; use Standard edition)";
    }
    return null;
  }
}

async function runSpotlight({ startPath, pattern, signal }) {
  const mdfind = resolveMdfind();
  if (!mdfind) return null;
  const searchStartPath = resolvePushdownStartPath(startPath, pattern);
  const query = buildSpotlightQuery(pattern);
  try {
    const { stdout } = await execFileAsync(mdfind, ["-onlyin", searchStartPath, query], {
      timeout: EXEC_TIMEOUT_MS,
      maxBuffer: EXEC_MAX_BUFFER,
      env: buildSafeChildEnv(),
      ...(signal ? { signal } : {}),
    });
    const lines = String(stdout || "")
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean);
    return { backend: "spotlight_mdfind", paths: lines };
  } catch {
    return null;
  }
}

const VALIDATE_CONCURRENCY = 16;

async function validateNativeCandidates({
  rawPaths,
  startPath,
  realRoots,
  matchPath,
  maxResults,
  signal = null,
  deadline = 0,
}) {
  const isWin = process.platform === "win32";
  const resolvedStart = path.resolve(startPath);
  const seen = new Set();
  const preFiltered = [];

  for (const raw of rawPaths) {
    if (signal?.aborted) return { hits: [], truncated: false, cancelled: true, budgetExhausted: false };
    if (deadline && Date.now() > deadline) return { hits: [], truncated: true, cancelled: false, budgetExhausted: true };
    if (typeof raw !== "string") continue;
    const trimmed = raw.trim();
    if (!trimmed) continue;
    const candidate = path.resolve(trimmed);
    const dedupKey = isWin ? candidate.toLowerCase() : candidate;
    if (seen.has(dedupKey)) continue;
    seen.add(dedupKey);

    const rel = path.relative(resolvedStart, candidate);
    if (!rel || rel === ".." || rel.startsWith(`..${path.sep}`) || rel.startsWith("../") || path.isAbsolute(rel)) {
      continue;
    }
    const relPosix = rel.replace(/\\/g, "/");
    const segs = relPosix.split("/");
    const dirSegs = segs.slice(0, -1);
    if (dirSegs.some((seg) => IGNORE_DIRS.has(seg))) continue;
    if (isSensitivePath(candidate) || isSensitivePath(relPosix)) continue;

    const baseName = segs[segs.length - 1];
    if (!matchPath(relPosix, baseName)) continue;
    preFiltered.push(candidate);
  }

  const hits = [];
  let truncated = false;
  let cancelled = false;
  let budgetExhausted = false;
  for (let i = 0; i < preFiltered.length; i += VALIDATE_CONCURRENCY) {
    if (signal?.aborted) {
      cancelled = true;
      break;
    }
    if (deadline && Date.now() > deadline) {
      budgetExhausted = true;
      truncated = true;
      break;
    }
    const batch = preFiltered.slice(i, i + VALIDATE_CONCURRENCY);
    const results = await Promise.all(
      batch.map(async (candidate) => {
        const realCandidate = await fs.realpath(candidate).catch(() => null);
        if (!realCandidate) return null;
        if (!isRealPathInsideRoots(realCandidate, realRoots)) return null;
        if (isSensitivePath(realCandidate)) return null;
        const st = await fs.stat(realCandidate).catch(() => null);
        if (!st || !st.isFile()) return null;
        return candidate;
      })
    );
    if (signal?.aborted) {
      cancelled = true;
      break;
    }
    for (const valid of results) {
      if (!valid) continue;
      if (hits.length >= maxResults) {
        truncated = true;
        break;
      }
      hits.push(valid);
    }
    if (truncated) break;
  }

  return { hits, truncated, cancelled, budgetExhausted };
}

export async function queryNativeFileIndex({
  startPath,
  realRoots,
  pattern,
  matchPath,
  maxResults,
  signal = null,
  deadline = 0,
  stateDir = "",
  disableHostCommands = false,
}) {
  if (disableHostCommands) {
    return { ok: false, hits: [], truncated: false, skipped: "host_commands_disabled" };
  }
  if (signal?.aborted) {
    return { ok: false, backend: "cancelled", hits: [], truncated: false, cancelled: true, reason: "cancelled" };
  }
  if (deadline && Date.now() > deadline) {
    return { ok: false, backend: "timeout", hits: [], truncated: true, budgetExhausted: true, reason: "timeout" };
  }
  if (isNativeSearchDisabled() && !_testRunner) {
    return { ok: false, backend: "disabled", hits: [], truncated: false };
  }
  if (!_testRunner && isInsideTmpDir(startPath)) {
    return { ok: false, backend: "skipped_tmp", hits: [], truncated: false };
  }

  const fetchLimit = Math.min(Math.max(Number(maxResults || 100) * 6, 300), 2000);
  let backendRes = null;

  if (_testRunner) {
    backendRes = await _testRunner({ startPath, realRoots, pattern, maxResults, fetchLimit, signal, deadline, stateDir });
    if (signal?.aborted) {
      return { ok: false, backend: "cancelled", hits: [], truncated: false, cancelled: true, reason: "cancelled" };
    }
    if (deadline && Date.now() > deadline) {
      return { ok: false, backend: "timeout", hits: [], truncated: true, budgetExhausted: true, reason: "timeout" };
    }
    if (!backendRes || !backendRes.ok || !Array.isArray(backendRes.paths)) {
      return { ok: false, backend: backendRes?.backend || "test_miss", hits: [], truncated: false };
    }
  } else if (process.platform === "win32") {
    backendRes = await runEverythingEs({ startPath, pattern, fetchLimit, signal });
    if (!backendRes) {
      backendRes = await runEverythingHttp({ startPath, pattern, fetchLimit, signal });
    }
    if (!backendRes && !(process.env.GEMINI_MCP_EVERYTHING_HTTP_URL || "").trim()) {
      backendRes = await runEverythingIpc({ startPath, pattern, fetchLimit, signal, stateDir });
    }
  } else if (process.platform === "darwin") {
    backendRes = await runSpotlight({ startPath, pattern, signal });
  }

  if (signal?.aborted) {
    return { ok: false, backend: "cancelled", hits: [], truncated: false, cancelled: true, reason: "cancelled" };
  }
  if (deadline && Date.now() > deadline) {
    return { ok: false, backend: "timeout", hits: [], truncated: true, budgetExhausted: true, reason: "timeout" };
  }

  if (!backendRes || !Array.isArray(backendRes.paths)) {
    return { ok: false, backend: "none", hits: [], truncated: false };
  }

  _lastActiveBackend = backendRes.backend || "native";
  _lastNativeNote = "";
  if (backendRes.paths.length === 0) {
    return { ok: false, backend: _lastActiveBackend, hits: [], truncated: false, reason: "empty_fallback" };
  }
  const validated = await validateNativeCandidates({
    rawPaths: backendRes.paths,
    startPath,
    realRoots,
    matchPath,
    maxResults,
    signal,
    deadline,
  });

  if (validated.cancelled) {
    return { ok: false, backend: _lastActiveBackend, hits: [], truncated: false, cancelled: true, reason: "cancelled" };
  }
  if (validated.budgetExhausted) {
    return {
      ok: false,
      backend: _lastActiveBackend,
      hits: validated.hits,
      truncated: true,
      budgetExhausted: true,
      reason: "timeout",
    };
  }
  if (validated.hits.length === 0) {
    return {
      ok: false,
      backend: _lastActiveBackend,
      hits: [],
      truncated: false,
      reason: "validated_empty_fallback",
    };
  }

  return {
    ok: true,
    backend: _lastActiveBackend,
    hits: validated.hits,
    truncated: validated.truncated,
  };
}

export function getNativeSearchInfo() {
  const disabled = isNativeSearchDisabled();
  let backend = _lastActiveBackend;
  if (!backend && !disabled) {
    if (process.platform === "win32") {
      if (_esCache.path) backend = "everything_es";
      else if ((process.env.GEMINI_MCP_EVERYTHING_HTTP_URL || "").trim()) backend = "everything_http";
      else if (_ipcExeCache.path) backend = "everything_ipc";
    } else if (process.platform === "darwin") {
      backend = fsSync.existsSync("/usr/bin/mdfind") ? "spotlight_mdfind" : null;
    }
  }
  return {
    platform: process.platform,
    enabled: !disabled && (process.platform === "win32" || process.platform === "darwin"),
    backend: disabled ? "disabled" : backend || "auto",
    ...(_lastNativeNote ? { note: _lastNativeNote } : {}),
  };
}
