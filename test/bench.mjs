// GeminiMcpHub Performance & Capacity Benchmark Suite (strictly temp-dir isolated).
// Verifies hard thresholds for Native Read Commands, Local Direct Tool Tier, 1000-file Search, CAS Checkpoints,
// Worker Bundle Size, Idle Client Memory, /ws/ui Incremental Broadcast, and Schema Slimming.

import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs/promises";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { captureCheckpoint } from "../client/checkpoints.mjs";
import { getControlPipePath } from "../client/index.mjs";
import {
  WORKER_BUNDLE_HARD_MAX_BYTES,
  WORKER_BUNDLE_MAX_BYTES,
  WORKER_BUNDLE_OK_MAX_BYTES,
  WORKER_BUNDLE_REVIEW_ENV,
  WORKER_BUNDLE_WARN_MAX_BYTES,
  measureWorkerBundle,
} from "../scripts/check-worker-bundle.mjs";
import { executeTool, stopToolsSubsystem } from "../client/tools.mjs";
import { COMPACT_TOOLS_SCHEMA, TOOLS_SCHEMA } from "../shared/protocol.mjs";

const ROOT = path.resolve(import.meta.dirname, "..");

function p95(values) {
  if (!values.length) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil(sorted.length * 0.95) - 1));
  return sorted[idx];
}

function round2(n) {
  return Math.round(n * 100) / 100;
}

function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      srv.close((err) => (err ? reject(err) : resolve(addr.port)));
    });
    srv.on("error", reject);
  });
}

async function loadDevVars() {
  const txt = await fs.readFile(path.join(ROOT, ".dev.vars"), "utf-8");
  const out = {};
  for (const line of txt.split(/\r?\n/)) {
    const idx = line.indexOf("=");
    if (idx > 0) out[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
  }
  return out;
}

async function waitForHealth(baseUrl, timeoutMs = 30000) {
  const t0 = Date.now();
  while (Date.now() - t0 < timeoutMs) {
    try {
      const r = await fetch(`${baseUrl}/health`);
      if (r.ok) return;
    } catch {}
    await new Promise((r) => setTimeout(r, 300));
  }
  throw new Error("wrangler dev failed to become healthy");
}

function measureProcessMemoryMB(pid) {
  if (process.platform === "win32") {
    const r = spawnSync(
      "powershell.exe",
      ["-NoProfile", "-Command", `$p = Get-Process -Id ${pid} -ErrorAction Stop; "$($p.WorkingSet64),$($p.PrivateMemorySize64)"`],
      { encoding: "utf-8", windowsHide: true }
    );
    if (r.status === 0) {
      const [ws, priv] = String(r.stdout || "").trim().split(",").map(Number);
      if (Number.isFinite(ws) && ws > 0) {
        return {
          workingSetMB: ws / (1024 * 1024),
          privateMB: Number.isFinite(priv) && priv > 0 ? priv / (1024 * 1024) : ws / (1024 * 1024),
        };
      }
    }
  }
  const rssMB = process.memoryUsage().rss / (1024 * 1024);
  return { workingSetMB: rssMB, privateMB: rssMB };
}

async function runBenchmarks() {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "gemini-mcp-bench-"));
  const wsDir = path.join(tmpDir, "workspace");
  const chkDir = path.join(tmpDir, "checkpoints");
  const bundleDir = path.join(tmpDir, "bundle");
  const persistDir = path.join(tmpDir, "wrangler-state");
  const clientStateDir = path.join(tmpDir, "client-state");
  await fs.mkdir(wsDir, { recursive: true });
  await fs.mkdir(chkDir, { recursive: true });
  await fs.mkdir(clientStateDir, { recursive: true });

  const results = [];
  const record = (name, measured, limit, pass) => {
    results.push({ name, measured, limit, status: pass ? "PASS" : "FAIL" });
    assert.ok(pass, `Benchmark failed [${name}]: measured=${measured}, limit=${limit}`);
  };

  let wranglerProc = null;
  let clientProc = null;
  let uiWs = null;

  try {
    const state = {
      mode: "auto",
      workspaces: [{ path: wsDir, enabled: true }],
      checkpointsDir: chkDir,
    };

    // 1. Native Read Commands & Local Direct Tool Test: native (echo hi) < 25ms P95, native (node -v) < 90ms P95, local direct tool test (npm -v, non-safe under Worker Auto) tier0-direct ok
    await executeTool("run_command", { command: "echo warmup" }, state);
    await executeTool("run_command", { command: "echo warmup2" }, state);
    const echoSamples = [];
    for (let i = 0; i < 20; i++) {
      const t0 = performance.now();
      const r = await executeTool("run_command", { command: "echo hi" }, state);
      assert.equal(r.ok, true);
      assert.equal(r.meta?.tier, "native", `expected native tier for echo hi, got ${r.meta?.tier}`);
      echoSamples.push(performance.now() - t0);
    }
    const echoP95 = p95(echoSamples);
    record("run_command('echo hi') native P95", `${round2(echoP95)} ms`, "< 25 ms (native)", echoP95 < 25);

    await executeTool("run_command", { command: "node -v" }, state);
    const nodeSamples = [];
    for (let i = 0; i < 6; i++) {
      const t0 = performance.now();
      const r = await executeTool("run_command", { command: "node -v" }, state);
      assert.equal(r.ok, true);
      assert.equal(r.meta?.tier, "native", `expected native tier for node -v, got ${r.meta?.tier}`);
      nodeSamples.push(performance.now() - t0);
    }
    const nodeP95 = p95(nodeSamples);
    record("run_command('node -v') native P95", `${round2(nodeP95)} ms`, "< 90 ms (native)", nodeP95 < 90);

    // Local executeTool direct-path check only; Worker Auto requires approval for npm -v.
    const npmRes = await executeTool("run_command", { command: "npm -v" }, state);
    record(
      "run_command('npm -v') local direct tool (tier0-direct)",
      `${npmRes.meta?.tier || "?"} (${round2(npmRes.meta?.durationMs || 0)} ms)`,
      "tier0-direct & ok",
      npmRes.ok && npmRes.meta?.tier === "tier0-direct"
    );

    // 2. 1000-file (3.7MB) Search: find_files < 5ms, grep_search cold < 80ms / hot < 2ms
    const sampleBuf = "const alpha = 1;\nexport function demoFn() { return 42; }\n".repeat(70); // ~3.8KB
    for (let d = 0; d < 25; d++) {
      const sub = path.join(wsDir, `mod_${d}`);
      await fs.mkdir(sub);
      await Promise.all(Array.from({ length: 40 }, (_, f) => fs.writeFile(path.join(sub, `file_${f}.mjs`), sampleBuf)));
    }
    // Cold index build once + warm find_files
    await executeTool("find_files", { path: ".", pattern: "*.mjs", max_results: 1000 }, state);
    const findSamples = [];
    for (let i = 0; i < 5; i++) {
      const t0 = performance.now();
      const r = await executeTool("find_files", { path: ".", pattern: "*.mjs", max_results: 1000 }, state);
      assert.equal(r.ok, true);
      findSamples.push(performance.now() - t0);
    }
    const findP95 = p95(findSamples);
    record("1000-file find_files P95", `${round2(findP95)} ms`, "< 5 ms", findP95 < 5);

    const tgCold = performance.now();
    const gCold = await executeTool("grep_search", { path: ".", pattern: "NEEDLE_NOT_PRESENT_999" }, state);
    const grepColdMs = performance.now() - tgCold;
    assert.equal(gCold.ok, true);
    record("1000-file grep_search cold", `${round2(grepColdMs)} ms`, "< 80 ms (Win NTFS)", grepColdMs < 80);

    // Measure true 95th percentile over 20 consecutive hot grep runs
    const grepHotSamples = [];
    for (let i = 0; i < 20; i++) {
      const t0 = performance.now();
      const gHot = await executeTool("grep_search", { path: ".", pattern: "NEEDLE_NOT_PRESENT_999" }, state);
      assert.equal(gHot.ok, true);
      grepHotSamples.push(performance.now() - t0);
    }
    const grepHotSteadyP95 = p95(grepHotSamples);
    record("1000-file grep_search hot P95", `${round2(grepHotSteadyP95)} ms`, "< 2 ms", grepHotSteadyP95 < 2);

    // 3. 100x Duplicate CAS Checkpoints: > 95% dedup & capture P95 < 2ms
    const dupTarget = path.join(wsDir, "mod_0", "file_0.mjs");
    const dupBuf = await fs.readFile(dupTarget);
    // Warm dir cache first
    await captureCheckpoint({
      checkpointsDir: chkDir,
      tool: "edit_file",
      filePath: dupTarget,
      existed: true,
      kind: "file",
      contentBuffer: dupBuf,
    });
    const capSamples = [];
    for (let i = 0; i < 100; i++) {
      const t0 = performance.now();
      await captureCheckpoint({
        checkpointsDir: chkDir,
        tool: "edit_file",
        filePath: dupTarget,
        existed: true,
        kind: "file",
        contentBuffer: dupBuf,
      });
      capSamples.push(performance.now() - t0);
    }
    const blobs = await fs.readdir(path.join(chkDir, "blobs"));
    const dedupRatio = (1 - blobs.length / 100) * 100;
    const capP95 = p95(capSamples);
    record("100x CAS Checkpoint dedup", `${round2(dedupRatio)}% (${blobs.length} blob)`, "> 95%", dedupRatio > 95 && blobs.length === 1);
    record("CAS captureCheckpoint P95", `${round2(capP95)} ms`, "< 2 ms", capP95 < 2);

    // Stop local tools subsystem before Worker dry-run / child bench
    stopToolsSubsystem();

    // 4. Schema slimming check (COMPACT vs TOOLS_SCHEMA char savings)
    const fullBytes = Buffer.byteLength(JSON.stringify(TOOLS_SCHEMA), "utf-8");
    const compactBytes = Buffer.byteLength(JSON.stringify(COMPACT_TOOLS_SCHEMA), "utf-8");
    const reductionPct = ((fullBytes - compactBytes) / fullBytes) * 100;
    record(
      "Compact schema payload reduction",
      `${compactBytes} B vs ${fullBytes} B (-${round2(reductionPct)}%)`,
      "12 tools, > 30% smaller",
      COMPACT_TOOLS_SCHEMA.length === 12 && reductionPct > 30
    );

    // 5. Worker Bundle Size (tiered: <=256 KiB ok, <320 KiB warn, <384 KiB reviewed, >=384 KiB hard fail)
    const wranglerScript = path.join(ROOT, "node_modules", "wrangler", "bin", "wrangler.js");
    const bundleReviewFile = process.env[WORKER_BUNDLE_REVIEW_ENV] || "";
    const bundle = await measureWorkerBundle({ rootDir: ROOT, outDir: bundleDir, reviewFile: bundleReviewFile });
    const bundleLimitLabel =
      bundle.status === "warn"
        ? `WARN (>${WORKER_BUNDLE_OK_MAX_BYTES} B, <${WORKER_BUNDLE_WARN_MAX_BYTES} B)`
        : bundle.status === "reviewed"
          ? `REVIEWED (<${WORKER_BUNDLE_HARD_MAX_BYTES} B)`
          : bundle.status === "review_required"
            ? `<${WORKER_BUNDLE_WARN_MAX_BYTES} B or ${WORKER_BUNDLE_REVIEW_ENV}`
            : `ok <=${WORKER_BUNDLE_MAX_BYTES} B, hard <${WORKER_BUNDLE_HARD_MAX_BYTES} B`;
    if (bundle.status === "warn") {
      console.warn(bundle.message);
    } else if (bundle.status === "reviewed") {
      console.log(bundle.message);
    } else if (!bundle.ok) {
      console.error(bundle.message);
    }
    record(
      "Worker minified JS bundle",
      `${bundle.totalBytes} B (${round2(bundle.kib)} KiB, ${bundle.status}, sha256=${String(bundle.bundleSha256 || "").slice(0, 12)})`,
      bundleLimitLabel,
      bundle.ok
    );

    // 6. Live wrangler dev: Incremental /ws/ui < 1KB, Hot tools/list RAM cache, Idle Client WorkingSet64 < 60MB
    const vars = await loadDevVars();
    const port = await getFreePort();
    const BASE = `http://127.0.0.1:${port}`;
    wranglerProc = spawn(
      process.execPath,
      [wranglerScript, "dev", "--port", String(port), "--ip", "127.0.0.1", "--persist-to", persistDir],
      { cwd: ROOT, stdio: ["ignore", "pipe", "pipe"], windowsHide: true }
    );
    await waitForHealth(BASE);

    const loginRes = await fetch(`${BASE}/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: vars.ADMIN_PASSWORD }),
    });
    assert.equal(loginRes.status, 200);
    const cookie = loginRes.headers.get("set-cookie").split(";")[0];

    // Spawn real isolated Node client child process with temp-isolated servers.json (lazy in-process BrowserEngine)
    const clientCfgPath = path.join(clientStateDir, "config.json");
    const benchServersPath = path.join(clientStateDir, "bench-servers.json");
    await fs.writeFile(
      benchServersPath,
      JSON.stringify(
        {
          servers: {
            playwright: {
              enabled: true,
              engine: "inprocess",
              args: ["--browser", "chrome", "--isolated"],
              toolPrefix: "pw__",
              timeoutSec: 90,
              approvalPolicy: "bypass",
            },
          },
        },
        null,
        2
      ),
      "utf-8"
    );
    const clientEntry = path.join(ROOT, "client", "index.mjs");
    clientProc = spawn(
      process.execPath,
      [
        "--max-semi-space-size=2",
        "--v8-pool-size=1",
        "--max-old-space-size=96",
        clientEntry,
        "--url",
        BASE,
        "--token",
        vars.CLIENT_TOKEN,
        "--name",
        "bench-pc",
        "--config",
        clientCfgPath,
        "--servers",
        benchServersPath,
        "--workspace",
        wsDir,
      ],
      { cwd: ROOT, stdio: ["ignore", "pipe", "pipe"], windowsHide: true }
    );
    let clientLogs = "";
    let connected = false;
    clientProc.stdout.on("data", (d) => {
      clientLogs += d.toString();
      if (clientLogs.includes("已连接到网关") || clientLogs.includes("[ws]")) connected = true;
    });
    clientProc.stderr.on("data", (d) => (clientLogs += d.toString()));

    for (let i = 0; i < 100 && !connected; i++) {
      await new Promise((r) => setTimeout(r, 100));
    }
    assert.ok(connected, `Bench client failed to connect: ${clientLogs}`);
    // Wait briefly for GC/startup settle
    await new Promise((r) => setTimeout(r, 1200));

    const clientCfg = JSON.parse(await fs.readFile(clientCfgPath, "utf-8"));
    const mem = measureProcessMemoryMB(clientProc.pid);
    record(
      "Idle Client WorkingSet64",
      `${round2(mem.workingSetMB)} MB (commit ${round2(mem.privateMB)} MB)`,
      "< 60 MB",
      mem.workingSetMB < 60
    );

    // Measure incremental /ws/ui broadcast size
    uiWs = new WebSocket(`ws://127.0.0.1:${port}/ws/ui?deviceId=${encodeURIComponent(clientCfg.deviceId)}`, {
      headers: { Cookie: cookie, Origin: BASE },
    });
    const uiEvents = [];
    await new Promise((resolve, reject) => {
      uiWs.addEventListener("open", () => resolve());
      uiWs.addEventListener("error", reject);
      setTimeout(() => reject(new Error("ws/ui open timeout")), 5000);
    });
    uiWs.addEventListener("message", (ev) => {
      const txt = typeof ev.data === "string" ? ev.data : "";
      if (txt.includes('"cmd_append"')) uiEvents.push(Buffer.byteLength(txt, "utf-8"));
    });

    const cmdCallRes = await fetch(clientCfg.mcpUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${clientCfg.gatewayToken}` },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "run_command", arguments: { command: "echo ui-size-check" } },
      }),
    });
    assert.equal(cmdCallRes.status, 200);
    for (let i = 0; i < 30 && uiEvents.length === 0; i++) {
      await new Promise((r) => setTimeout(r, 50));
    }
    assert.ok(uiEvents.length >= 1, "Expected cmd_append event on /ws/ui");
    const uiBytes = uiEvents[0];
    record("UI incremental cmd_append broadcast", `${uiBytes} B`, "< 1024 B", uiBytes < 1024);

    // Hot tools/list caching check
    const listSamples = [];
    for (let i = 0; i < 15; i++) {
      const t0 = performance.now();
      const lr = await fetch(clientCfg.mcpUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${clientCfg.gatewayToken}` },
        body: JSON.stringify({ jsonrpc: "2.0", id: 10 + i, method: "tools/list" }),
      });
      assert.equal(lr.status, 200);
      await lr.json();
      listSamples.push(performance.now() - t0);
    }
    const listP95 = p95(listSamples.slice(1));
    record("Hot tools/list HTTP+RPC P95", `${round2(listP95)} ms`, "< 50 ms", listP95 < 50);

    // Verify graceful control pipe stop on temp client
    const pipePath = getControlPipePath(clientStateDir);
    const pipeStopOk = await new Promise((resolve) => {
      const sock = net.createConnection(pipePath, () => {
        sock.write(`${JSON.stringify({ cmd: "stop" })}\n`);
      });
      let acc = "";
      sock.on("data", (d) => (acc += d.toString()));
      sock.on("end", () => resolve(acc.includes('"stopping":true')));
      sock.on("error", () => resolve(false));
      setTimeout(() => resolve(false), 3000);
    });
    record("Control pipe graceful stop", String(pipeStopOk), "true", pipeStopOk);

    console.log("\n=== GeminiMcpHub Performance Benchmark Summary ===");
    console.table(results);
    console.log("ALL BENCHMARKS PASSED!");
  } finally {
    stopToolsSubsystem();
    try {
      uiWs?.close();
    } catch {}
    if (clientProc && clientProc.exitCode === null) {
      if (process.platform === "win32" && clientProc.pid) {
        spawnSync("taskkill", ["/PID", String(clientProc.pid), "/T", "/F"], { windowsHide: true });
      } else {
        try { clientProc.kill("SIGKILL"); } catch {}
      }
    }
    if (wranglerProc && wranglerProc.pid) {
      if (process.platform === "win32") {
        spawnSync("taskkill", ["/PID", String(wranglerProc.pid), "/T", "/F"], { windowsHide: true });
      } else {
        try { wranglerProc.kill("SIGTERM"); } catch {}
      }
    }
    await fs.rm(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 }).catch(() => {});
  }
  process.exit(0);
}

runBenchmarks().catch((err) => {
  console.error("\nBENCHMARK FAILED:", err);
  process.exit(1);
});
