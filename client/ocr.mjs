// Zero-dependency Windows offline OCR bridge using Windows PowerShell 5.1 + WinRT Windows.Media.Ocr.

import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { buildSafeChildEnv } from "./proc-util.mjs";

const DEFAULT_OCR_TIMEOUT_MS = 15000;
const MAX_OCR_CHARS = 16384;

const PS_OCR_SCRIPT = `
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
  $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation\`1'
})[0]
function Await-WinRt($WinRtTask, $ResultType) {
  $netTask = $asTaskGeneric.MakeGenericMethod($ResultType).Invoke($null, @($WinRtTask))
  $netTask.Wait(-1) | Out-Null
  return $netTask.Result
}
[void][Windows.Storage.StorageFile, Windows.Storage, ContentType=WindowsRuntime]
[void][Windows.Graphics.Imaging.BitmapDecoder, Windows.Graphics, ContentType=WindowsRuntime]
[void][Windows.Graphics.Imaging.SoftwareBitmap, Windows.Graphics, ContentType=WindowsRuntime]
[void][Windows.Media.Ocr.OcrEngine, Windows.Foundation, ContentType=WindowsRuntime]
$engine = [Windows.Media.Ocr.OcrEngine]::TryCreateFromUserProfileLanguages()
if (-not $engine) {
  throw 'No Windows OCR language pack available.'
}
$imgPath = $env:GEMINIMCP_OCR_IMAGE
$file = Await-WinRt ([Windows.Storage.StorageFile]::GetFileFromPathAsync($imgPath)) ([Windows.Storage.StorageFile])
$stream = Await-WinRt ($file.OpenAsync([Windows.Storage.FileAccessMode]::Read)) ([Windows.Storage.Streams.IRandomAccessStream])
try {
  $decoder = Await-WinRt ([Windows.Graphics.Imaging.BitmapDecoder]::CreateAsync($stream)) ([Windows.Graphics.Imaging.BitmapDecoder])
  $bitmap = Await-WinRt ($decoder.GetSoftwareBitmapAsync()) ([Windows.Graphics.Imaging.SoftwareBitmap])
  try {
    $ocrResult = Await-WinRt ($engine.RecognizeAsync($bitmap)) ([Windows.Media.Ocr.OcrResult])
    $lines = @()
    foreach ($line in $ocrResult.Lines) {
      if ($line.Text) { $lines += $line.Text }
    }
    [Console]::Write(($lines -join "\`n"))
  } finally {
    if ($bitmap -is [System.IDisposable]) { $bitmap.Dispose() }
  }
} finally {
  if ($stream -is [System.IDisposable]) { $stream.Dispose() }
}
`.trim();

const PS_OCR_ENCODED = Buffer.from(PS_OCR_SCRIPT, "utf16le").toString("base64");

let _testOcrRunner = null;

export function setOcrRunnerForTest(fn) {
  _testOcrRunner = typeof fn === "function" ? fn : null;
}

export function isWindowsOcrSupported() {
  return process.platform === "win32";
}

function getImageExtension(mimeType) {
  const m = String(mimeType || "").toLowerCase();
  if (m.includes("jpeg") || m.includes("jpg")) return ".jpg";
  if (m.includes("webp")) return ".webp";
  if (m.includes("bmp")) return ".bmp";
  return ".png";
}

function getWinPowerShellExe() {
  const sysRoot = process.env.SystemRoot || process.env.SYSTEMROOT || "C:\\Windows";
  return path.join(sysRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
}

function killOcrChild(child) {
  if (!child) return;
  const pid = child.pid;
  if (process.platform === "win32" && pid) {
    try {
      const k = spawn("taskkill", ["/PID", String(pid), "/T", "/F"], { windowsHide: true, stdio: "ignore" });
      k.on("error", () => {
        try {
          child.kill();
        } catch {}
      });
      return;
    } catch {}
  }
  try {
    child.kill("SIGKILL");
  } catch {}
}

export async function recognizeImageBuffer(imageBuffer, opts = {}) {
  if (opts.disableHostCommands) {
    return { ok: false, text: "", error: "Windows offline OCR is disabled (disableHostCommands=true)." };
  }
  if (_testOcrRunner) {
    return await _testOcrRunner(imageBuffer, opts);
  }
  if (!isWindowsOcrSupported()) {
    return { ok: false, text: "", error: "Windows offline OCR is only supported on win32." };
  }
  const buf = Buffer.isBuffer(imageBuffer)
    ? imageBuffer
    : typeof imageBuffer === "string"
      ? Buffer.from(imageBuffer, "base64")
      : null;
  if (!buf || buf.length === 0) {
    return { ok: false, text: "", error: "Empty image buffer." };
  }

  const ext = getImageExtension(opts.mimeType);
  const tmpFile = path.join(
    os.tmpdir(),
    `geminimcp-ocr-${process.pid}-${crypto.randomBytes(6).toString("hex")}${ext}`
  );
  const timeoutMs = Math.max(1000, Number(opts.timeoutMs || DEFAULT_OCR_TIMEOUT_MS));
  const signal = opts.signal || null;
  if (signal?.aborted) {
    return { ok: false, text: "", error: "OCR cancelled." };
  }

  try {
    await fs.writeFile(tmpFile, buf);
    const psExe = getWinPowerShellExe();
    return await new Promise((resolve) => {
      let settled = false;
      let stdout = "";
      let stderr = "";
      let timer = null;

      const child = spawn(
        psExe,
        ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", PS_OCR_ENCODED],
        {
          windowsHide: true,
          stdio: ["ignore", "pipe", "pipe"],
          env: {
            ...buildSafeChildEnv(),
            GEMINIMCP_OCR_IMAGE: tmpFile,
          },
        }
      );

      const finish = (res) => {
        if (settled) return;
        settled = true;
        if (timer) clearTimeout(timer);
        if (signal && onAbort) {
          signal.removeEventListener("abort", onAbort);
        }
        resolve(res);
      };

      const onAbort = () => {
        killOcrChild(child);
        finish({ ok: false, text: "", error: "OCR cancelled." });
      };

      if (signal) {
        signal.addEventListener("abort", onAbort, { once: true });
      }

      timer = setTimeout(() => {
        killOcrChild(child);
        finish({ ok: false, text: "", error: `OCR timed out after ${Math.round(timeoutMs / 1000)}s.` });
      }, timeoutMs);
      timer.unref?.();

      child.stdout.on("data", (chunk) => {
        if (stdout.length < MAX_OCR_CHARS * 2) {
          stdout += chunk.toString("utf-8");
        }
      });
      child.stderr.on("data", (chunk) => {
        if (stderr.length < 4096) {
          stderr += chunk.toString("utf-8");
        }
      });
      child.on("error", (err) => {
        finish({ ok: false, text: "", error: err.message });
      });
      child.on("close", (code) => {
        if (code !== 0) {
          finish({ ok: false, text: "", error: stderr.trim() || `powershell.exe exited with code ${code}` });
          return;
        }
        const trimmed = stdout.trim();
        const text = trimmed.length > MAX_OCR_CHARS
          ? `${trimmed.slice(0, MAX_OCR_CHARS)}\n... [OCR text truncated]`
          : trimmed;
        finish({ ok: true, text });
      });
    });
  } catch (err) {
    return { ok: false, text: "", error: err.message };
  } finally {
    await fs.unlink(tmpFile).catch(() => {});
  }
}
