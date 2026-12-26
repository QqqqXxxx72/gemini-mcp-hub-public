// Engineering maintenance checks: domain-policy SSOT sync & behavioral parity, shared timeout math,
// Node version alignment across manifests/README, and tool schema / console consistency.

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs/promises";
import path from "node:path";
import { McpHub, isEgoServerConfig as hubIsEgoServerConfig } from "../client/mcp-hub.mjs";
import { canonicalLockKey } from "../client/path-locks.mjs";
import { isSensitivePathSegments } from "../shared/sensitive.mjs";
import { isEgoServerConfig as configIsEgoServerConfig } from "../client/ego-config.mjs";
import { executeTool, stopToolsSubsystem } from "../client/tools.mjs";
import * as sharedDomain from "../shared/domain-policy.mjs";
import * as publicDomain from "../public/domain-policy.js";
import { checkOrSyncSharedAssets } from "../scripts/sync-shared-assets.mjs";
import { builtinSchemas, COMPACT_TOOLS_SCHEMA, DEFAULT_TOOLS_SCHEMA, TOOLS_SCHEMA } from "../shared/protocol.mjs";
import {
  clampDiagnosticsTimeoutSec,
  clampVerifyTimeoutSec,
  computeBatchTimeoutSec,
  getBatchStepRpcTimeoutMs,
  getBatchStepTimeoutSec,
  getEditVerifyApprovalTimeoutSec,
  getEditVerifyRpcTimeoutMs,
} from "../shared/timeouts.mjs";
import { assertNoSecretLeak, createMockOutput, createMockTtyInput } from "./helpers/mock-tty.mjs";

const ROOT = path.resolve(import.meta.dirname, "..");

async function testDomainPolicySingleSourceAndParity() {
  const { drifted } = await checkOrSyncSharedAssets({ checkOnly: true });
  assert.deepEqual(drifted, [], `Shared asset drift detected: ${drifted.join(", ")}`);

  const ruleCases = [
    "http://127.0.0.1:3456/panel",
    "https://*.Example.COM/foo",
    "[::1]:8080",
    "::1",
    "::ffff:127.0.0.1",
    "::ffff:7f00:1",
    "localhost",
    "*.example.org",
    "bad domain with spaces",
    "example.com:99999",
    "",
  ];
  for (const raw of ruleCases) {
    assert.equal(
      publicDomain.normalizeDomainRule(raw),
      sharedDomain.normalizeDomainRule(raw),
      `normalizeDomainRule mismatch for ${JSON.stringify(raw)}`
    );
  }

  const pol = {
    blockedDomains: ["127.0.0.1", "evil.com"],
    allowedDomains: ["127.0.0.1:3456", "good.org"],
    strictAllowlist: true,
  };
  const evalUrls = [
    "http://127.0.0.1:3456/api",
    "http://127.0.0.1:8080/api",
    "https://sub.good.org/page",
    "https://evil.com/",
    "https://other.net/",
  ];
  for (const u of evalUrls) {
    assert.deepEqual(
      publicDomain.evaluateDomainPolicy(u, pol),
      sharedDomain.evaluateDomainPolicy(u, pol),
      `evaluateDomainPolicy mismatch for ${u}`
    );
  }
  console.log("[PASS] domain-policy SSOT sync & behavioral parity");
}

function testSharedTimeoutCalculations() {
  assert.equal(clampVerifyTimeoutSec(undefined), 45);
  assert.equal(clampVerifyTimeoutSec(120), 120);
  assert.equal(clampVerifyTimeoutSec(999), 180);
  assert.equal(getEditVerifyApprovalTimeoutSec(120), 135);
  assert.equal(getEditVerifyRpcTimeoutMs(120), 140000);
  assert.equal(getEditVerifyRpcTimeoutMs(10), 45000);

  const s1 = getBatchStepTimeoutSec("edit_file", { verify: "npm test", verify_timeout_sec: 120 });
  const s2 = getBatchStepTimeoutSec("edit_files_batch", { verify: "npm test", verify_timeout_sec: 180 });
  const cmd = getBatchStepTimeoutSec("run_command", { timeout_sec: 120 });
  const diag = getBatchStepTimeoutSec("code_diagnostics", { timeout_sec: 90 });
  assert.equal(clampDiagnosticsTimeoutSec(undefined), 60);
  assert.equal(clampDiagnosticsTimeoutSec(999), 120);
  assert.equal(s1, 135);
  assert.equal(s2, 195);
  assert.equal(cmd, 130);
  assert.equal(diag, 100);
  assert.equal(getBatchStepRpcTimeoutMs("code_diagnostics", { timeout_sec: 90 }), 100000);
  assert.equal(getBatchStepRpcTimeoutMs("code_diagnostics", { timeout_sec: 10 }), 45000);

  assert.equal(
    getBatchStepRpcTimeoutMs("edit_file", { verify: "npm test", verify_timeout_sec: 120 }),
    140000
  );
  assert.equal(computeBatchTimeoutSec([s1, s2], "sequential"), 135 + 195 + 15);
  assert.equal(computeBatchTimeoutSec([cmd, cmd, s1], "parallel"), 135 + 15);
  assert.equal(computeBatchTimeoutSec(Array(12).fill(500), "sequential"), 3600);
  console.log("[PASS] shared timeout math & parallel/sequential budgets");
}

async function testVersionAndDocsAccuracy() {
  const pkg = JSON.parse(await fs.readFile(path.join(ROOT, "package.json"), "utf-8"));
  const lock = JSON.parse(await fs.readFile(path.join(ROOT, "package-lock.json"), "utf-8"));
  const readme = await fs.readFile(path.join(ROOT, "README.md"), "utf-8");

  assert.equal(pkg.engines?.node, ">=22.19.0");
  assert.equal(pkg.type, "module");
  assert.equal(lock.packages?.[""]?.engines?.node, ">=22.19.0");
  assert.equal(lock.packages?.["node_modules/wrangler"]?.engines?.node, ">=22.19.0");
  assert.match(readme, />=\s*22\.19\.0/);
  assert.doesNotMatch(readme, />=\s*22\.(?:0|12)\.0/);

  assert.equal(pkg.dependencies["playwright-core"], lock.packages["node_modules/playwright-core"].version);
  assert.ok(!pkg.dependencies["@playwright/mcp"] && !pkg.dependencies.playwright);
  assert.equal(builtinSchemas("compat"), TOOLS_SCHEMA);
  assert.equal(builtinSchemas("compact"), COMPACT_TOOLS_SCHEMA);
  assert.equal(builtinSchemas(), DEFAULT_TOOLS_SCHEMA);
  assert.equal(builtinSchemas("unknown"), DEFAULT_TOOLS_SCHEMA);
  // Compact schema invariant
  assert.equal(COMPACT_TOOLS_SCHEMA.length, 12);
  const fullBytes = Buffer.byteLength(JSON.stringify(TOOLS_SCHEMA), "utf-8");
  const compactBytes = Buffer.byteLength(JSON.stringify(COMPACT_TOOLS_SCHEMA), "utf-8");
  assert.ok(compactBytes < fullBytes * 0.7, "COMPACT_TOOLS_SCHEMA must stay > 30% smaller");

  // Schema & doc promises check
  const chkSchema = TOOLS_SCHEMA.find((t) => t.name === "checkpoints");
  assert.ok(chkSchema?.inputSchema?.properties?.action?.enum?.includes("restore_batch"));
  assert.ok(chkSchema?.inputSchema?.properties?.checkpoint_ids);
  assert.ok(chkSchema?.inputSchema?.properties?.batch_id);

  const diagSchema = TOOLS_SCHEMA.find((t) => t.name === "code_diagnostics");
  // P1-01 contract update: code_diagnostics runs project checkers in writable workspaces so it is not unconditionally read-only
  assert.ok(diagSchema && diagSchema.annotations?.readOnlyHint === false);
  assert.ok(!COMPACT_TOOLS_SCHEMA.some((t) => t.name === "code_diagnostics"));

  // Slimming must preserve argument constraints and annotations.
  const shape = obj => JSON.stringify(obj, (k, v) => k === "description" ? undefined : v);
  for (const schema of [...DEFAULT_TOOLS_SCHEMA, ...COMPACT_TOOLS_SCHEMA]) {
    assert.equal(shape(schema), shape(TOOLS_SCHEMA.find(t => t.name === schema.name)));
  }
  assert.equal(DEFAULT_TOOLS_SCHEMA.length, 14);
  const defaultNames = new Set(DEFAULT_TOOLS_SCHEMA.map((t) => t.name));
  for (const hidden of ["grep_search", "find_files", "project_tree", "list_dir", "edit_file"]) {
    assert.ok(!defaultNames.has(hidden), `${hidden} should be hidden in default schema`);
    assert.ok(TOOLS_SCHEMA.some((t) => t.name === hidden), `${hidden} must stay listed in compat schema`);
  }
  const defaultBytes = Buffer.byteLength(JSON.stringify(DEFAULT_TOOLS_SCHEMA), "utf-8");
  assert.ok(defaultBytes <= 10240, `DEFAULT_TOOLS_SCHEMA must stay <= 10 KiB (got ${defaultBytes} B)`);
  assert.ok(defaultBytes < fullBytes * 0.8);
  // 4.2 servers.example.json safe defaults
  const exCfg = JSON.parse(await fs.readFile(path.join(ROOT, "servers.example.json"), "utf-8"));
  for (const key of ["playwright", "playwright_cdp"]) {
    const srv = exCfg.servers?.[key];
    assert.equal(srv.engine, "inprocess");
    assert.equal(srv.allowUnsafeBrowserCode, false);
    assert.equal(srv.command, undefined);
    assert.ok(srv, `Expected ${key} in servers.example.json`);
    assert.equal(srv.enabled, false, `${key} must be disabled by default in servers.example.json`);
    assert.equal(srv.approvalPolicy, "auto", `${key} must use approvalPolicy 'auto' in servers.example.json`);
    assert.ok(srv.approvalTools?.includes("browser_run_code_unsafe"), `${key} must keep browser_run_code_unsafe approval`);
    assert.ok(srv.approvalTools?.includes("browser_evaluate"), `${key} must keep browser_evaluate approval`);
    for (const host of ["localhost", "127.0.0.1", "::1", "0.0.0.0"]) {
      assert.ok(srv.blockedDomains?.includes(host), `${key} must block ${host}`);
    }
  }
  const egoSrv = exCfg.servers?.ego;
  assert.ok(egoSrv, "Expected ego in servers.example.json");
  assert.equal(egoSrv.enabled, false, "ego must be disabled by default in servers.example.json");
  assert.equal(egoSrv.engine, "ego", "ego must declare engine='ego'");
  assert.equal(egoSrv.profileMode, "isolated", "ego must default to profileMode='isolated'");
  assert.equal(egoSrv.allowPersonalProfile, false, "ego must default allowPersonalProfile=false");
  assert.equal(egoSrv.strictAllowlist, true, "ego must default strictAllowlist=true");
  assert.deepEqual(egoSrv.allowedDomains, [], "ego example must not allow any real domains");
  assert.equal(egoSrv.approvalPolicy, "always", "ego must use approvalPolicy='always'");
  for (const host of ["localhost", "127.0.0.1", "::1", "0.0.0.0"]) {
    assert.ok(egoSrv.blockedDomains?.includes(host), `ego must block ${host}`);
  }

  const batchSchema = TOOLS_SCHEMA.find((t) => t.name === "batch_tools");
  assert.match(batchSchema.description, /job_status|38s/i);
  assert.match(readme, /restore_batch/);
  assert.match(readme, /JOB_RUNNING/);

  // Schema factory isolation: repeated field/verify/annotation/required objects must not share mutable refs
  const editFileSchema = TOOLS_SCHEMA.find((t) => t.name === "edit_file");
  const editBatchSchema = TOOLS_SCHEMA.find((t) => t.name === "edit_files_batch");
  const chkToolSchema = TOOLS_SCHEMA.find((t) => t.name === "checkpoints");
  assert.notEqual(editFileSchema.inputSchema.properties.verify_cwd, editBatchSchema.inputSchema.properties.verify_cwd);
  assert.notEqual(
    editFileSchema.inputSchema.properties.edits.items,
    editBatchSchema.inputSchema.properties.files.items.properties.edits.items
  );
  assert.notEqual(editFileSchema.annotations, chkToolSchema.annotations);
  assert.notEqual(editFileSchema.inputSchema.required, editBatchSchema.inputSchema.required);
  assert.equal("description" in chkToolSchema.inputSchema.properties.checkpoint_ids.items, false);
  console.log("[PASS] Node version alignment, schemas & README accuracy");
}

async function testStartupLazyLoadAndGrepParity() {
  // 1. Export parity without forcing eager ego-browser load during index import
  assert.equal(hubIsEgoServerConfig({ engine: "ego" }), true);
  assert.equal(configIsEgoServerConfig({ engine: "ego" }), true);
  assert.equal(hubIsEgoServerConfig({ engine: "playwright" }), false);
  assert.equal(hubIsEgoServerConfig(null), false);

  // 2. Fresh subprocess module load graph: client/index.mjs & non-ego McpHub MUST NOT load ego-browser, ego-worker, or shared/protocol.mjs
  const scratchBase = path.join(ROOT, "project", "_scratch", "s3-perf");
  await fs.mkdir(scratchBase, { recursive: true });
  const tmpDir = await fs.mkdtemp(path.join(scratchBase, "maint-"));
  try {
    const srvPath = path.join(tmpDir, "pw-only-servers.json");
    await fs.writeFile(
      srvPath,
      JSON.stringify({
        servers: {
          playwright: {
            enabled: true,
            command: "node",
            args: ["${PROJECT_ROOT}/node_modules/@playwright/mcp/cli.js", "--isolated"],
            toolPrefix: "pw__",
            approvalPolicy: "auto",
          },
          ego: {
            enabled: false,
            engine: "ego",
            profileMode: "isolated",
            profileId: "Profile 9",
          },
        },
      }),
      "utf-8"
    );

    const logFile = path.join(tmpDir, "loaded-modules.log");
    const hookSrc = `
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

let hookRoot = "";
let hookLog = "";

export async function initialize(data) {
  hookRoot = data.rootDir;
  hookLog = data.logFile;
}

export async function resolve(specifier, context, nextResolve) {
  const res = await nextResolve(specifier, context);
  if (hookRoot && hookLog && res?.url?.startsWith("file:")) {
    const filePath = fileURLToPath(res.url);
    const rel = path.relative(hookRoot, filePath).replace(/\\\\/g, "/");
    if (rel && !rel.startsWith("..") && !path.isAbsolute(rel)) {
      fs.appendFileSync(hookLog, rel + "\\n", "utf-8");
    }
  }
  return res;
}
`;
    const hookUrl = `data:text/javascript;base64,${Buffer.from(hookSrc, "utf-8").toString("base64")}`;
    const probeCode = `
import path from "node:path";
import { register } from "node:module";
import { pathToFileURL } from "node:url";

const rootDir = process.cwd();
const parentUrl = pathToFileURL(path.join(rootDir, "package.json")).href;
register(${JSON.stringify(hookUrl)}, parentUrl, {
  data: { rootDir, logFile: ${JSON.stringify(logFile)} },
});

const idx = await import(pathToFileURL(path.join(rootDir, "client", "index.mjs")).href);
const { McpHub } = await import(pathToFileURL(path.join(rootDir, "client", "mcp-hub.mjs")).href);

const { readFileSync } = await import("node:fs");
const readModules = () => readFileSync(${JSON.stringify(logFile)}, "utf8").split("\\n");
const initialModules = readModules();
await import(pathToFileURL(path.join(rootDir, "client", "tools.mjs")).href);
const toolsModules = readModules();
const hub = new McpHub({ configPath: ${JSON.stringify(srvPath)}, projectRoot: rootDir, stateDir: ${JSON.stringify(tmpDir)} });
await hub.start();
await hub.stop();
console.log(JSON.stringify({ hasRunClient: typeof idx.runClient === "function", initialModules, toolsModules }));
`;
    const rawOut = execFileSync(
      process.execPath,
      ["--max-semi-space-size=2", "--v8-pool-size=1", "--max-old-space-size=96", "--input-type=module", "-e", probeCode],
      { cwd: ROOT, encoding: "utf-8", stdio: ["ignore", "pipe", "pipe"] }
    );
    const jsonLine = rawOut.trim().split(/\r?\n/).at(-1);
    const probe = JSON.parse(jsonLine);
    const loadedText = await fs.readFile(logFile, "utf-8");
    const loadedSet = new Set(loadedText.split(/\r?\n/).map((s) => s.trim()).filter(Boolean));
    assert.equal(probe.hasRunClient, true);
    for (const file of ["tools", "shell-pool", "stdio-mcp", "browser-engine"]) {
      assert.ok(!probe.initialModules.includes(`client/${file}.mjs`), file);
    }
    assert.ok(probe.toolsModules.includes("client/tools.mjs"));
    for (const module of ["browser-engine", "diagnostics", "outline", "fast-search"]) {
      assert.ok(!probe.toolsModules.includes(`client/${module}.mjs`), module);
    }
    const { WorkspaceFsIndexManager } = await import("../client/fs-index.mjs");
    const index = new WorkspaceFsIndexManager();
    const pendingBuild = index.getIndexedFilesForSubpath([tmpDir], tmpDir);
    const detached = [...index.roots.values()][0];
    index.putCachedTextDirect(srvPath, "cached");
    index.syncRoots([tmpDir]);
    assert.equal(index.getCachedTextDirect(srvPath), "cached");
    index.syncRoots([]);
    assert.equal(await pendingBuild, null);
    assert.equal(detached.watcher, null);
    assert.equal(index.cachedBytes, 0);
    assert.equal(index.getCachedTextDirect(srvPath), null);
    for (const required of ["client/index.mjs", "client/mcp-hub.mjs", "client/ego-config.mjs", "client/browser-engine.mjs"]) {
      assert.ok(loadedSet.has(required), `Load hook probe did not observe expected module ${required}; saw ${[...loadedSet].sort().join(", ")}`);
    }
    for (const forbidden of ["client/ego-browser.mjs", "client/ego-worker.mjs", "shared/protocol.mjs"]) {
      assert.ok(!loadedSet.has(forbidden), `Non-ego startup must NOT eagerly load ${forbidden}`);
    }

    // 3. Index source guard: status handler dynamically loads shared/protocol.mjs (no hardcoded 19/21)
    const indexSrc = await fs.readFile(path.join(ROOT, "client", "index.mjs"), "utf-8");
    assert.doesNotMatch(indexSrc, /^import\s+\{[^}]*TOOLS_SCHEMA[^}]*\}\s+from\s+"\.\.\/shared\/protocol\.mjs"/m);
    assert.match(indexSrc, /import\("\.\.\/shared\/protocol\.mjs"\)/);
    assert.match(indexSrc, /externalToolsCount\s*\+\s*TOOLS_SCHEMA\.length/);

    // 4. grep_search parity: identical files, distinct files, large (>16KiB) file, cross-line regex, and max_results truncation
    const wsDir = path.join(tmpDir, "grep-ws");
    await fs.mkdir(wsDir, { recursive: true });
    const sharedBody = "alpha\nconst hit = 'NEEDLE_TOKEN';\nbeta\n";
    const files = [];
    for (let i = 0; i < 8; i++) {
      const name = `same_${i}.mjs`;
      files.push(name);
      await fs.writeFile(path.join(wsDir, name), sharedBody, "utf-8");
    }
    await fs.writeFile(path.join(wsDir, "diff_a.mjs"), "const x = 'NEEDLE_TOKEN'; // A\n", "utf-8");
    await fs.writeFile(path.join(wsDir, "diff_b.mjs"), "const y = 'OTHER'; // B\n", "utf-8");
    await fs.writeFile(path.join(wsDir, "big.txt"), `${"z".repeat(20000)}\nBIG_NEEDLE_LINE\n`, "utf-8");

    const wsState = {
      mode: "auto",
      workspaces: [{ path: wsDir, enabled: true, readOnly: false }],
      localWorkspaces: [{ path: wsDir, enabled: true, readOnly: false }],
    };
    const allHits = await executeTool("grep_search", { path: ".", pattern: "NEEDLE_TOKEN", max_results: 50 }, wsState);
    assert.equal(allHits.ok, true);
    for (const name of [...files, "diff_a.mjs"]) {
      assert.ok(allHits.text.includes(name), `Missing hit for ${name}: ${allHits.text}`);
    }
    assert.ok(!allHits.text.includes("diff_b.mjs"));

    const truncHits = await executeTool("grep_search", { path: ".", pattern: "NEEDLE_TOKEN", max_results: 3 }, wsState);
    assert.equal(truncHits.ok, true);
    assert.ok(truncHits.text.includes("max_results"), `Expected max_results truncation: ${truncHits.text}`);
    const hitLines = truncHits.text.split(/\r?\n/).filter((l) => l.includes("NEEDLE_TOKEN"));
    assert.equal(hitLines.length, 3);

    const bigHit = await executeTool("grep_search", { path: ".", pattern: "BIG_NEEDLE_LINE" }, wsState);
    assert.equal(bigHit.ok, true);
    assert.ok(bigHit.text.includes("big.txt:2: BIG_NEEDLE_LINE"));

    // Cross-line pattern hits whole-text prefilter ("im") but matches 0 single lines
    const crossMiss = await executeTool("grep_search", { path: ".", pattern: "alpha\\r?\\nconst hit" }, wsState);
    assert.equal(crossMiss.ok, true);
    assert.equal(crossMiss.text, "(no matches)");

    // Anchor regex parity (^const x)
    const anchorHit = await executeTool("grep_search", { path: ".", pattern: "^const x" }, wsState);
    assert.equal(anchorHit.ok, true);
    assert.ok(anchorHit.text.includes("diff_a.mjs:1: const x = 'NEEDLE_TOKEN'; // A"));
    assert.ok(!anchorHit.text.includes("diff_b.mjs"));
    // 5. Lazy-loaded ego path preserves profile authorization & single-instance rejection without opening ports
    const badEgoCfg = path.join(tmpDir, "bad-ego-servers.json");
    await fs.writeFile(
      badEgoCfg,
      JSON.stringify({
        servers: {
          ego_bad: { enabled: true, engine: "ego" },
        },
      }),
      "utf-8"
    );
    const egoHub = new McpHub({ configPath: badEgoCfg, projectRoot: ROOT, stateDir: tmpDir });
    await egoHub.start();
    const egoRt = egoHub.serverRuntime.get("ego_bad");
    assert.equal(egoRt?.status, "error", "Unauthorized ego config must fail cleanly via lazy-loaded EgoBrowserServer");
    assert.match(egoRt?.error || "", /profile|authorization/i);
    await egoHub.stop();

    const { isEgoServerConfig: egoBrowserIsEgo } = await import("../client/ego-browser.mjs");
    assert.equal(egoBrowserIsEgo({ engine: "ego" }), true);
    assert.equal(egoBrowserIsEgo({ engine: "playwright" }), false);
  } finally {
    stopToolsSubsystem();
    await fs.rm(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 }).catch(() => {});
  }
  console.log("[PASS] non-ego lazy-load graph, dynamic TOOLS_SCHEMA count & grep_search parity");
}

async function testHubStopEpochAndRestart() {
  const scratchBase = path.join(ROOT, "project", "_scratch", "s3-perf");
  await fs.mkdir(scratchBase, { recursive: true });
  const tmpDir = await fs.mkdtemp(path.join(scratchBase, "hub-stop-"));
  const { EgoBrowserServer } = await import("../client/ego-browser.mjs");
  const origEnsureStarted = EgoBrowserServer.prototype.ensureStarted;
  const origStop = EgoBrowserServer.prototype.stop;
  const assertEmptyHub = (hub, label) => {
    assert.deepEqual(
      [hub.servers.size, hub.serverConfigs.size, hub._serverTools.size, hub.getExposedSchemas().length, hub.toolRoutes.size],
      [0, 0, 0, 0, 0],
      `Expected empty hub after stop in '${label}'`
    );
  };
  try {
    const cfgPath = path.join(tmpDir, "ego-stop.json");
    const egoCfg = {
      enabled: true,
      engine: "ego",
      profileMode: "isolated",
      profileId: "Profile 9",
      strictAllowlist: true,
      allowedDomains: [],
    };
    const egoCfg2 = {
      enabled: true,
      engine: "ego",
      profileMode: "isolated",
      profileId: "Profile 10",
      strictAllowlist: true,
      allowedDomains: [],
    };
    await fs.writeFile(cfgPath, JSON.stringify({ servers: { demo: egoCfg } }), "utf-8");

    // 1. public start() immediately followed by stop()
    {
      const hub = new McpHub({ configPath: cfgPath, stateDir: tmpDir, projectRoot: tmpDir });
      const pending = hub.start();
      await hub.stop();
      await pending;
      assertEmptyHub(hub, "public-start");
    }

    // 2. direct _startSingleServer() interrupted during initial async await
    {
      const hub = new McpHub({ configPath: cfgPath, stateDir: tmpDir, projectRoot: tmpDir });
      hub.rawServers.set("demo", egoCfg);
      const pending = hub._startSingleServer("demo", egoCfg);
      await hub.stop();
      await pending;
      assertEmptyHub(hub, "mount");
    }

    // 3. delayed ensureStarted() interrupted by stop() must release stale instance,
    //    skip subsequent servers in the loop, and never delete a newer server instance
    {
      const multiCfgPath = path.join(tmpDir, "ego-multi.json");
      await fs.writeFile(multiCfgPath, JSON.stringify({ servers: { demo: egoCfg, demo2: egoCfg2 } }), "utf-8");
      const hub = new McpHub({ configPath: multiCfgPath, stateDir: tmpDir, projectRoot: tmpDir });
      const entered = Promise.withResolvers();
      const gate = Promise.withResolvers();
      const startedIds = [];
      let staleStoppedCount = 0;
      let staleRef = null;
      const sentinelNewSrv = { stop: async () => { throw new Error("Must never stop newer sentinel server"); } };

      EgoBrowserServer.prototype.ensureStarted = async function () {
        startedIds.push(this.id);
        staleRef = this;
        const schemas = await origEnsureStarted.call(this);
        entered.resolve();
        await gate.promise;
        return schemas;
      };
      EgoBrowserServer.prototype.stop = async function () {
        if (this === staleRef) staleStoppedCount++;
        return await origStop.call(this);
      };
      let pending;
      try {
        pending = hub.start();
        await entered.promise;
        await hub.stop();
        // Simulate a newer instance installed under the same serverId before stale ensureStarted settles.
        hub.servers.set("demo", sentinelNewSrv);
        gate.resolve();
        await pending;
      } finally {
        EgoBrowserServer.prototype.ensureStarted = origEnsureStarted;
        EgoBrowserServer.prototype.stop = origStop;
      }
      assert.deepEqual(startedIds, ["demo"], "Stale loop must not advance to demo2 after stop()");
      assert.ok(staleStoppedCount >= 1, "Stale server instance must be stopped/released");
      assert.equal(hub.servers.get("demo"), sentinelNewSrv, "Stale cleanup must not remove a newer server instance");
      hub.servers.delete("demo");
      assertEmptyHub(hub, "delayed-discovery");
    }

    // 4. queued reloadServer() before stop() must not mount after stop()
    {
      const hub = new McpHub({ configPath: cfgPath, stateDir: tmpDir, projectRoot: tmpDir });
      await hub.start();
      assert.equal(hub.getExposedSchemas().length, 8);
      const qSingle = hub.reloadServer("demo");
      const qAll = hub.reloadServer("");
      await hub.stop();
      const [rSingle, rAll] = await Promise.all([qSingle, qAll]);
      assert.equal(rSingle.ok, false);
      assert.equal(rSingle.status, 409);
      assert.equal(rAll.ok, false);
      assert.equal(rAll.status, 409);
      assertEmptyHub(hub, "queued-reload");

      // 5. Explicit new start() after stop() works cleanly and exposes all 8 ego tools
      await hub.start();
      assert.equal(hub.servers.size, 1);
      assert.equal(hub.serverConfigs.size, 1);
      assert.equal(hub.getExposedSchemas().length, 8);
      assert.equal(hub.toolRoutes.size, 8);
      assert.equal(hub.servers.get("demo")?.getSpawnCount?.() ?? 0, 0);

      // Local upsert keeps rawEntry identity valid and updates timeoutSec cleanly
      const up = await hub.upsertServer("demo", { timeoutSec: 45 });
      assert.equal(up.ok, true, up.error);
      assert.equal(hub.getExposedSchemas().length, 8);
      await hub.stop();
      assertEmptyHub(hub, "explicit-restart-stop");
    }

    // 6. Deterministic microtask-window regression: stop() firing in the double-microtask window
    //    immediately after ensureStarted() returns a resolved promise must leave zero residue.
    {
      const hub = new McpHub({ configPath: cfgPath, stateDir: tmpDir, projectRoot: tmpDir });
      let stopPromise = null;
      EgoBrowserServer.prototype.ensureStarted = function () {
        const schemas = origEnsureStarted.call(this);
        queueMicrotask(() => {
          queueMicrotask(() => {
            stopPromise = hub.stop();
          });
        });
        return schemas;
      };
      try {
        await hub.start();
        if (stopPromise) await stopPromise;
      } finally {
        EgoBrowserServer.prototype.ensureStarted = origEnsureStarted;
      }
      assert.ok(stopPromise, "Expected stop() to fire in the post-ensureStarted microtask");
      assertEmptyHub(hub, "microtask-window-after-discovery");
    }
  } finally {
    EgoBrowserServer.prototype.ensureStarted = origEnsureStarted;
    EgoBrowserServer.prototype.stop = origStop;
    await fs.rm(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 }).catch(() => {});
  }
  console.log("[PASS] McpHub stop-epoch isolation, stale release & explicit restart");
}

async function collectMjsFiles(dirPath, out = []) {
  const entries = await fs.readdir(dirPath, { withFileTypes: true }).catch(() => []);
  for (const e of entries) {
    const full = path.join(dirPath, e.name);
    if (e.isDirectory()) {
      await collectMjsFiles(full, out);
    } else if (e.isFile() && /\.(?:m|c)?js$/i.test(e.name)) {
      out.push(full);
    }
  }
  return out;
}

async function testNode22ApiCompatGate() {
  // Enforce async module.register() across the Node >= 22.19.0 host baseline (disallow registerHooks outside embedded Win24 resource).
  const unsupportedSym = "register" + "Hooks";
  const unsupportedImportRe = new RegExp(
    `(?:\\b(?:import|export)\\s*\\{[^}]*\\b${unsupportedSym}\\b[^}]*\\}\\s*from\\s*["'](?:node:)?module["']|\\b${unsupportedSym}\\s*\\()`
  );
  // Self-verify guard catches static imports, template-string child imports, and direct calls
  assert.equal(unsupportedImportRe.test(`import { ${unsupportedSym} } from "node:module";`), true);
  assert.equal(unsupportedImportRe.test(`\`import { ${unsupportedSym} } from 'module';\``), true);
  assert.equal(unsupportedImportRe.test(`mod.${unsupportedSym}({});`), true);
  assert.equal(unsupportedImportRe.test(`import { register } from "node:module";`), false);

  const embeddedRunnerRel = "client/windows/project-test-runner.js";
  const scanDirs = ["client", "worker", "shared", "scripts", "test"];
  const offenders = [];
  let sawEmbeddedRunner = false;
  const hostRunnerImportRe = /(?:from|require\s*\(|import\s*\()\s*["'][^"']*project-test-runner\.js["']/;
  for (const d of scanDirs) {
    const files = await collectMjsFiles(path.join(ROOT, d));
    for (const file of files) {
      const rel = path.relative(ROOT, file).replace(/\\/g, "/");
      const src = await fs.readFile(file, "utf-8");
      if (rel !== embeddedRunnerRel && d !== "test" && hostRunnerImportRe.test(src)) {
        offenders.push(`host-import:${rel}`);
      }
      if (unsupportedImportRe.test(src)) {
        if (rel === embeddedRunnerRel) {
          sawEmbeddedRunner = true;
        } else {
          offenders.push(rel);
        }
      }
    }
  }
  assert.deepEqual(
    offenders,
    [],
    `Disallowed Node 22.19 host API (${unsupportedSym}) found in: ${offenders.join(", ")}. Use module.register() instead.`
  );
  // Positive guards for the sole Windows embedded helper resource targeting Node 24.14+ only.
  if (sawEmbeddedRunner) {
    const buildPs1 = await fs.readFile(path.join(ROOT, "scripts", "build-windows-syntax.ps1"), "utf-8");
    assert.match(buildPs1, /if\s*\(\$ProjectTest\)[\s\S]*?project-test-runner\.js[\s\S]*?\/resource:[^\s"]+,GmhProjectTest\.runner\.js/);
    const ptSrc = await fs.readFile(path.join(ROOT, "client", "project-test.mjs"), "utf-8");
    assert.match(ptSrc, /v\[0\]\s*>\s*24\s*\|\|\s*\(v\[0\]\s*===\s*24\s*&&\s*v\[1\]\s*>=\s*14\)/);
    assert.match(ptSrc, /getPlatform\(\)\s*!==\s*"win32"\s*\|\|\s*getArch\(\)\s*!==\s*"x64"/);
  }
  console.log("[PASS] Node 22.19 API compatibility gate (no registerHooks outside embedded Win24 resource)");
}

async function testDefaultSuiteCoverage() {
  const pkg = JSON.parse(await fs.readFile(path.join(ROOT, "package.json"), "utf8"));
  const commands = pkg.scripts.test.split("&&").map((s) => s.trim());
  // Real-profile tests require separate opt-in. Every other suite must run once.
  const suites = (await fs.readdir(path.join(ROOT, "test")))
    .filter((name) => name.endsWith(".test.mjs") && name !== "ego-live.test.mjs")
    .map((name) => "node test/" + name);
  assert.deepEqual(commands.filter((s) => s.endsWith(".test.mjs")).sort(), suites.sort());
  console.log("[PASS] npm test covers all default test suites exactly once");
}

async function testConsoleSources() {
  const publicDir = path.join(ROOT, "public");
  const forbidden = new RegExp(
    [
      String.raw`(?:\.\s*(?:innerHTML|outerHTML)|\[\s*['"\x60](?:innerHTML|outerHTML)['"\x60]\s*\])\s*(?:\+=|\|\|=|&&=|\?\?=|=(?!=))`,
      String.raw`(?:\.\s*insertAdjacentHTML|\[\s*['"\x60]insertAdjacentHTML['"\x60]\s*\])\s*(?:\?\.\s*)?\(`,
      String.raw`(?:\beval|\(\s*(?:0\s*,\s*)?(?:(?:globalThis|window|self)\s*\.\s*)?eval\s*\)|\[\s*['"\x60]eval['"\x60]\s*\])\s*(?:\?\.\s*)?\(`,
      String.raw`(?:\b(?:new\s+)?(?:(?:globalThis|window|self)\s*\.\s*)?Function|\[\s*['"\x60]Function['"\x60]\s*\])\s*(?:\?\.\s*)?\(`,
    ].join("|")
  );
  // Self-verify: match actual DOM HTML writes / dynamic eval calls, not bare nouns or reads.
  assert.equal(forbidden.test(`el.innerHTML = x`), true);
  assert.equal(forbidden.test(`el.outerHTML += x`), true);
  assert.equal(forbidden.test(`el["innerHTML"] = x`), true);
  assert.equal(forbidden.test(`el.insertAdjacentHTML("beforeend", x)`), true);
  assert.equal(forbidden.test(`eval(x)`), true);
  assert.equal(forbidden.test(`(0, eval)(x)`), true);
  assert.equal(forbidden.test(`window["eval"](x)`), true);
  assert.equal(forbidden.test(`new Function(x)`), true);
  assert.equal(forbidden.test(`Function(x)`), true);
  assert.equal(forbidden.test(`// avoid innerHTML, outerHTML, insertAdjacentHTML, eval, and Function`), false);
  assert.equal(forbidden.test(`const msg = "never use innerHTML or eval";`), false);
  assert.equal(forbidden.test(`if (el.innerHTML === "") {}`), false);
  assert.equal(forbidden.test(`const html = el.outerHTML;`), false);
  assert.equal(forbidden.test(`if (typeof fn === "function" || fn instanceof Function) {}`), false);
  for (const file of await fs.readdir(publicDir)) {
    if (!/^console(?:-.*)?\.js$/.test(file)) continue;
    const src = await fs.readFile(path.join(publicDir, file), "utf8");
    assert.doesNotMatch(src, forbidden, file + ": build nodes with textContent");
  }
  console.log("[PASS] console module source guards");
}

async function testRepositoryBoundaries() {
  if (await fs.stat(path.join(ROOT, ".git")).catch(err => {
    if (err.code !== "ENOENT") throw err;
  })) {
    const paths = execFileSync("git", ["ls-files", "-z"], { cwd: ROOT, encoding: "utf8" }).split("\0");
    assert.equal(paths.filter(isSensitivePathSegments).length, 0, "Sensitive files in Git index");
  }
  if (process.platform === "win32") {
    const missing = path.join(ROOT, "project", "_scratch", "Missing-File.TXT");
    assert.equal(await canonicalLockKey(path.toNamespacedPath(missing)), await canonicalLockKey(missing.toLowerCase()));
  }
}

async function testFirstRunSecretPromptAndTokenRedaction() {
  const { readSecret, promptFirstRunConfig } = await import("../client/secret-prompt.mjs");
  const { runClient } = await import("../client/index.mjs");

  const secret = "tok_S3cr3t_AbCdEf_987654";

  // 1. Basic typing, backspace (DEL & BS), ANSI arrow/delete ignore, Ctrl+U clear, split UTF-8, zero echo, restore state
  {
    const tty = createMockTtyInput({ isTTY: true, isRaw: false, paused: true });
    const out = createMockOutput();
    const p = readSecret("请输入 CLIENT_TOKEN: ", { input: tty.input, output: out.output });
    assert.equal(tty.input.isRaw, true, "raw mode must be enabled during secret entry");
    tty.input.emit("data", Buffer.from("wrong\x15", "utf8")); // Ctrl+U clears buffer
    tty.input.emit("data", Buffer.from("tok_S3cr", "utf8"));
    tty.input.emit("data", Buffer.from("X\x7f", "utf8")); // DEL removes X
    tty.input.emit("data", Buffer.from("3t_A\x1b[D\x1b[3~", "utf8")); // Ignore arrow/delete CSI
    tty.input.emit("data", Buffer.from("Y\x08", "utf8")); // BS removes Y
    const multiByte = Buffer.from("🔑", "utf8");
    tty.input.emit("data", multiByte.subarray(0, 2)); // Split UTF-8 code point
    tty.input.emit("data", multiByte.subarray(2));
    tty.input.emit("data", Buffer.from("\x7f", "utf8")); // Remove whole surrogate pair
    tty.input.emit("data", Buffer.from("bCdEf_987654\r", "utf8"));
    const got = await p;
    assert.equal(got, secret);
    assert.equal(tty.input.isRaw, false, "raw mode must be restored after submit");
    assert.deepEqual(tty.rawModeCalls, [true, false]);
    assert.equal(tty.input.isPaused(), true, "paused state must be restored after submit");
    assert.deepEqual(tty.listenerCounts(), { data: 0, end: 0, close: 0, error: 0, keypress: 0 });
    assert.equal(out.getText(), "请输入 CLIENT_TOKEN: \n", "zero echo: no chars or asterisks allowed");
    assertNoSecretLeak(out.getText(), secret, "readSecret basic stdout");
  }

  // 2. Paste handling: plain CRLF paste, bracketed paste (split across chunks + trailing newline), and multiline rejection
  {
    const tty = createMockTtyInput({ isTTY: true, isRaw: true, paused: false });
    const out = createMockOutput();
    const p = readSecret("请输入 CLIENT_TOKEN: ", { input: tty.input, output: out.output });
    tty.input.emit("data", Buffer.from(`${secret}\r\nextra_ignored`, "utf8"));
    assert.equal(await p, secret);
    assert.equal(tty.input.isRaw, true, "pre-existing raw mode=true must be preserved");
    assert.equal(tty.input.isPaused(), false, "pre-existing flowing state must be preserved");
    assertNoSecretLeak(out.getText(), secret, "plain paste stdout");
  }
  {
    const tty = createMockTtyInput({ isTTY: true, isRaw: false, paused: true });
    const out = createMockOutput();
    const p = readSecret("请输入 CLIENT_TOKEN: ", { input: tty.input, output: out.output });
    tty.input.emit("data", Buffer.from("\x1b[200", "utf8"));
    tty.input.emit("data", Buffer.from(`~${secret}\r\n\x1b[`, "utf8"));
    tty.input.emit("data", Buffer.from("201~\r", "utf8"));
    assert.equal(await p, secret);
    assert.equal(tty.input.isRaw, false);
    assertNoSecretLeak(out.getText(), secret, "bracketed paste stdout");
  }
  {
    const tty = createMockTtyInput({ isTTY: true, isRaw: false, paused: true });
    const out = createMockOutput();
    const p = readSecret("请输入 CLIENT_TOKEN: ", { input: tty.input, output: out.output });
    tty.input.emit("data", Buffer.from(`\x1b[200~${secret}\nsecond_line\x1b[201~\r`, "utf8"));
    await assert.rejects(p, (err) => {
      assert.equal(err.code, "ERR_SECRET_INPUT_MULTILINE");
      assertNoSecretLeak(err.message, secret, "multiline paste error");
      return true;
    });
    assert.equal(tty.input.isRaw, false);
    assert.deepEqual(tty.listenerCounts(), { data: 0, end: 0, close: 0, error: 0, keypress: 0 });
  }

  // 3. Cancellation (Ctrl+C), EOF (Ctrl+D & stream end), AbortSignal, and stream/runtime error restoration
  {
    const tty = createMockTtyInput({ isTTY: true, isRaw: false, paused: true });
    const out = createMockOutput();
    const p = readSecret("请输入 CLIENT_TOKEN: ", { input: tty.input, output: out.output });
    tty.input.emit("data", Buffer.from(`${secret.slice(0, 12)}\x03`, "utf8"));
    await assert.rejects(p, (err) => {
      assert.equal(err.code, "ABORT_ERR");
      assertNoSecretLeak(err.message, secret, "Ctrl+C error");
      return true;
    });
    assert.equal(tty.input.isRaw, false);
    assert.equal(tty.input.isPaused(), true);
    assert.deepEqual(tty.listenerCounts(), { data: 0, end: 0, close: 0, error: 0, keypress: 0 });
    assertNoSecretLeak(out.getText(), secret, "Ctrl+C stdout");
  }
  {
    const tty = createMockTtyInput({ isTTY: true, isRaw: false, paused: true });
    const out = createMockOutput();
    const p = readSecret("请输入 CLIENT_TOKEN: ", { input: tty.input, output: out.output });
    tty.input.emit("data", Buffer.from(`${secret.slice(0, 10)}\x04`, "utf8"));
    await assert.rejects(p, { code: "ERR_SECRET_INPUT_EOF" });
    assert.equal(tty.input.isRaw, false);
    assert.deepEqual(tty.listenerCounts(), { data: 0, end: 0, close: 0, error: 0, keypress: 0 });
    assertNoSecretLeak(out.getText(), secret, "Ctrl+D stdout");
  }
  {
    const tty = createMockTtyInput({ isTTY: true, isRaw: false, paused: true });
    const out = createMockOutput();
    const p = readSecret("请输入 CLIENT_TOKEN: ", { input: tty.input, output: out.output });
    tty.input.emit("data", Buffer.from("partial", "utf8"));
    tty.input.end();
    await assert.rejects(p, { code: "ERR_SECRET_INPUT_EOF" });
    assert.equal(tty.input.isRaw, false);
    assert.deepEqual(tty.listenerCounts(), { data: 0, end: 0, close: 0, error: 0, keypress: 0 });
  }
  {
    const ac = new AbortController();
    const tty = createMockTtyInput({ isTTY: true, isRaw: false, paused: true });
    const out = createMockOutput();
    const p = readSecret("请输入 CLIENT_TOKEN: ", { input: tty.input, output: out.output, signal: ac.signal });
    tty.input.emit("data", Buffer.from(secret.slice(0, 10), "utf8"));
    ac.abort();
    await assert.rejects(p, { code: "ABORT_ERR" });
    assert.equal(tty.input.isRaw, false);
    assert.deepEqual(tty.listenerCounts(), { data: 0, end: 0, close: 0, error: 0, keypress: 0 });
  }
  {
    // Synchronous exception from resume() must still restore raw mode & detach listeners
    const tty = createMockTtyInput({
      isTTY: true,
      isRaw: false,
      paused: true,
      resumeImpl: () => {
        throw new Error("boom_resume");
      },
    });
    const out = createMockOutput();
    await assert.rejects(readSecret("请输入 CLIENT_TOKEN: ", { input: tty.input, output: out.output }), /boom_resume/);
    assert.equal(tty.input.isRaw, false);
    assert.deepEqual(tty.rawModeCalls, [true, false]);
    assert.deepEqual(tty.listenerCounts(), { data: 0, end: 0, close: 0, error: 0, keypress: 0 });
  }
  {
    // Input stream 'error' event mid-entry must restore terminal state and never leak buffer
    const tty = createMockTtyInput({ isTTY: true, isRaw: false, paused: true });
    const out = createMockOutput();
    const p = readSecret("请输入 CLIENT_TOKEN: ", { input: tty.input, output: out.output });
    tty.input.emit("data", Buffer.from(secret.slice(0, 10), "utf8"));
    tty.input.emit("error", new Error("tty_read_fault"));
    await assert.rejects(p, /tty_read_fault/);
    assert.equal(tty.input.isRaw, false);
    assert.deepEqual(tty.listenerCounts(), { data: 0, end: 0, close: 0, error: 0, keypress: 0 });
    assertNoSecretLeak(out.getText(), secret, "stream error stdout");
  }
  {
    // Non-TTY / missing setRawMode must fail closed immediately
    const nonTty = createMockTtyInput({ isTTY: false, hasSetRawMode: false });
    const out = createMockOutput();
    await assert.rejects(readSecret("请输入 CLIENT_TOKEN: ", { input: nonTty.input, output: out.output }), {
      code: "ERR_SECRET_INPUT_NOT_TTY",
    });
    await assert.rejects(
      promptFirstRunConfig({ input: nonTty.input, output: out.output, defaultName: "host", defaultWorkspace: "ws" }),
      { code: "ERR_SECRET_INPUT_NOT_TTY" }
    );
    assert.equal(out.getText(), "");
  }
  {
    // Failure in setRawMode(false) during restore must still pause, detach listeners, and never leak secret
    let calls = 0;
    const tty = createMockTtyInput({
      isTTY: true,
      isRaw: false,
      paused: true,
      setRawModeImpl: (next) => {
        calls++;
        if (!next && calls >= 2) {
          throw new Error("restore_failed");
        }
      },
    });
    const out = createMockOutput();
    const p = readSecret("请输入 CLIENT_TOKEN: ", { input: tty.input, output: out.output });
    tty.input.emit("data", Buffer.from(`${secret}\r`, "utf8"));
    await assert.rejects(p, (err) => {
      assert.match(err.message, /restore_failed/);
      assertNoSecretLeak(err.message, secret, "restore error");
      return true;
    });
    assert.equal(tty.input.isPaused(), true);
    assert.deepEqual(tty.listenerCounts(), { data: 0, end: 0, close: 0, error: 0, keypress: 0 });
    assertNoSecretLeak(out.getText(), secret, "restore error stdout");
  }
  {
    // Oversized input must be rejected cleanly and restore terminal state
    const tty = createMockTtyInput({ isTTY: true, isRaw: false, paused: true });
    const out = createMockOutput();
    const p = readSecret("请输入 CLIENT_TOKEN: ", { input: tty.input, output: out.output });
    tty.input.emit("data", Buffer.from("x".repeat(8200), "utf8"));
    await assert.rejects(p, { code: "ERR_SECRET_INPUT_TOO_LONG" });
    assert.equal(tty.input.isRaw, false);
    assert.deepEqual(tty.listenerCounts(), { data: 0, end: 0, close: 0, error: 0, keypress: 0 });
  }

  // 4. End-to-end runClient first-run guided flow (mocked fetch, zero network), empty token refusal,
  //    no echo/log/readline-history leak, and startup gatewayToken fragment-free banner.
  const scratchRoot = path.join(ROOT, "project", "_scratch");
  const scratchBase = path.join(scratchRoot, "secret-prompt");
  const hadProjectDir = await fs.stat(path.join(ROOT, "project")).then(() => true, () => false);
  const hadScratchRoot = await fs.stat(scratchRoot).then(() => true, () => false);
  await fs.mkdir(scratchBase, { recursive: true });
  const tmpDir = await fs.mkdtemp(path.join(scratchBase, "run-"));
  const origFetch = globalThis.fetch;
  const origLog = console.log;
  const origError = console.error;
  const origStdoutWrite = process.stdout.write;
  try {
    // 4a. Empty / whitespace CLIENT_TOKEN must NOT register or write config.json
    let fetchCalls = 0;
    globalThis.fetch = async () => {
      fetchCalls++;
      throw new Error("fetch must not be called");
    };
    const emptyCfgPath = path.join(tmpDir, "empty-config.json");
    const emptyWs = path.join(tmpDir, "empty-ws");
    const emptyTty = createMockTtyInput({ isTTY: true, isRaw: false, paused: true });
    const emptyOut = createMockOutput({
      onWrite(text) {
        if (text.includes("Worker 网关地址")) {
          queueMicrotask(() => emptyTty.input.write("http://127.0.0.1:8787\r"));
        } else if (text.includes("请输入 CLIENT_TOKEN:")) {
          queueMicrotask(() => emptyTty.input.write("   \r"));
        }
      },
    });
    await assert.rejects(
      runClient({
        subcommand: "init",
        config: emptyCfgPath,
        workspace: emptyWs,
        input: emptyTty.input,
        output: emptyOut.output,
        maxStartupRetries: 1,
      }),
      { code: "ERR_EMPTY_CLIENT_TOKEN" }
    );
    assert.equal(fetchCalls, 0, "empty CLIENT_TOKEN must not call register API");
    await assert.rejects(fs.access(emptyCfgPath), { code: "ENOENT" });
    assert.equal(emptyTty.input.isRaw, false);

    // 4b. Ctrl+C during CLIENT_TOKEN prompt in runClient must NOT register or write config.json
    const cancelCfgPath = path.join(tmpDir, "cancel-config.json");
    const cancelTty = createMockTtyInput({ isTTY: true, isRaw: false, paused: true });
    const cancelOut = createMockOutput({
      onWrite(text) {
        if (text.includes("Worker 网关地址")) {
          queueMicrotask(() => cancelTty.input.write("http://127.0.0.1:8787\r"));
        } else if (text.includes("请输入 CLIENT_TOKEN:")) {
          queueMicrotask(() => cancelTty.input.write(`${secret.slice(0, 10)}\x03`));
        }
      },
    });
    await assert.rejects(
      runClient({
        subcommand: "init",
        config: cancelCfgPath,
        workspace: emptyWs,
        input: cancelTty.input,
        output: cancelOut.output,
        maxStartupRetries: 1,
      }),
      { code: "ABORT_ERR" }
    );
    assert.equal(fetchCalls, 0, "Ctrl+C during CLIENT_TOKEN prompt must not call register API");
    await assert.rejects(fs.access(cancelCfgPath), { code: "ENOENT" });
    assert.equal(cancelTty.input.isRaw, false);
    assertNoSecretLeak(cancelOut.getText(), secret, "runClient Ctrl+C stdout");

    // 4c. Empty URL must NOT prompt for CLIENT_TOKEN or register
    const emptyUrlTty = createMockTtyInput({ isTTY: true, isRaw: false, paused: true });
    const emptyUrlOut = createMockOutput({
      onWrite(text) {
        if (text.includes("Worker 网关地址")) {
          queueMicrotask(() => emptyUrlTty.input.write("   \r"));
        }
      },
    });
    await assert.rejects(
      runClient({
        subcommand: "init",
        config: path.join(tmpDir, "empty-url-config.json"),
        input: emptyUrlTty.input,
        output: emptyUrlOut.output,
        maxStartupRetries: 1,
      }),
      { code: "ERR_EMPTY_SERVER_URL" }
    );
    assert.equal(fetchCalls, 0, "empty URL must not call register API");
    assert.ok(!emptyUrlOut.getText().includes("CLIENT_TOKEN"), "empty URL must abort before secret prompt");

    // 4d. Non-TTY runClient first-run must fail closed without calling register API
    const nonTtyInput = createMockTtyInput({ isTTY: false, hasSetRawMode: false });
    const nonTtyOut = createMockOutput();
    await assert.rejects(
      runClient({
        subcommand: "init",
        config: path.join(tmpDir, "nontty-config.json"),
        input: nonTtyInput.input,
        output: nonTtyOut.output,
        maxStartupRetries: 1,
      }),
      { code: "ERR_SECRET_INPUT_NOT_TTY" }
    );
    assert.equal(fetchCalls, 0, "non-TTY first-run must not call register API");

    for (const url of ["http://hub.example.org", "https://user@example.org", "https://example.org/?key=123", "invalid"]) {
      const tty = createMockTtyInput();
      const out = createMockOutput({ onWrite(text) {
        if (text.includes("Worker 网关地址")) queueMicrotask(() => tty.input.write(url + "\r"));
      } });
      await assert.rejects(promptFirstRunConfig({ input: tty.input, output: out.output }), { code: "ERR_INVALID_SERVER_URL" });
      assert.ok(!out.getText().includes("CLIENT_TOKEN"));
    }

    // 4e. Happy path first-run interactive registration + startup banner + log file check
    const gwToken = "gw_SuperSecret_Value_Z9Y8X7";
    let seenAuthHeader = "";
    globalThis.fetch = async (url, init) => {
      fetchCalls++;
      assert.equal(String(url), "http://127.0.0.1:8787/api/client/register");
      seenAuthHeader = init?.headers?.["X-Client-Token"] || "";
      return new Response(
        JSON.stringify({
          deviceId: "dev_prompt_test",
          deviceSecret: "dev_sec_prompt_test_123456",
          name: "PromptDev",
          mcpUrl: "http://127.0.0.1:8787/mcp/dev_prompt_test",
          wsUrl: "ws://127.0.0.1:8787/ws/dev_prompt_test",
          gatewayToken: gwToken,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    };

    const okCfgPath = path.join(tmpDir, "ok-config.json");
    const okWs = path.join(tmpDir, "ok-ws");
    const logPath = path.join(tmpDir, "client.log");
    const loggedLines = [];
    console.log = (...a) => loggedLines.push(a.join(" "));
    console.error = (...a) => loggedLines.push(a.join(" "));
    const okTty = createMockTtyInput({ isTTY: true, isRaw: false, paused: true });
    const okOut = createMockOutput({
      onWrite(text) {
        if (text.includes("Worker 网关地址")) {
          queueMicrotask(() => okTty.input.write("http://127.0.0.1:8787\r"));
        } else if (text.includes("请输入 CLIENT_TOKEN:")) {
          queueMicrotask(() => okTty.input.write(`${secret}\r`));
        } else if (text.includes("设备名称")) {
          queueMicrotask(() => okTty.input.write("PromptDev\r"));
        } else if (text.includes("默认工作区目录")) {
          queueMicrotask(() => okTty.input.write(`${okWs}\r`));
        }
      },
    });
    const res = await runClient({
      subcommand: "init",
      config: okCfgPath,
      "log-file": logPath,
      input: okTty.input,
      output: okOut.output,
      maxStartupRetries: 1,
    });
    await res.stop();
    await new Promise((r) => setTimeout(r, 30));

    assert.equal(fetchCalls, 1);
    assert.equal(seenAuthHeader, secret);
    assert.equal(res.cfg.clientToken, secret);
    assert.equal(res.cfg.gatewayToken, gwToken);
    assert.equal(okTty.input.isRaw, false);
    assert.equal(okTty.listenerCounts().end, 0);
    assert.equal(okTty.listenerCounts().close, 0);
    assert.equal(okTty.listenerCounts().error, 0);
    assert.equal(okTty.listenerCounts().keypress, 0);
    assert.ok(
      okTty.input.listeners("data").every((fn) => fn.name !== "onSecretData"),
      "readSecret listener must be detached after promptFirstRunConfig"
    );

    const savedCfg = JSON.parse(await fs.readFile(okCfgPath, "utf-8"));
    assert.equal(savedCfg.clientToken, secret);
    assert.equal(savedCfg.gatewayToken, gwToken);

    const outText = okOut.getText();
    const logText = loggedLines.join("\n");
    const fileLogText = await fs.readFile(logPath, "utf-8").catch(() => "");
    assertNoSecretLeak(outText, secret, "runClient prompt output (CLIENT_TOKEN)");
    assertNoSecretLeak(outText, gwToken, "runClient prompt output (gatewayToken)");
    assertNoSecretLeak(logText, secret, "runClient console output (CLIENT_TOKEN)");
    assertNoSecretLeak(logText, gwToken, "runClient console output (gatewayToken)");
    assertNoSecretLeak(fileLogText, secret, "runClient log file (CLIENT_TOKEN)");
    assertNoSecretLeak(fileLogText, gwToken, "runClient log file (gatewayToken)");
    assert.match(logText, /gatewayToken.*完整值已写入配置文件或见 Web 控制台/);

    // 4d. Existing non-interactive --url/--token flow unchanged and banner still hides gatewayToken fragments
    loggedLines.length = 0;
    const directCfgPath = path.join(tmpDir, "direct-config.json");
    const directRes = await runClient({
      subcommand: "init",
      url: "http://127.0.0.1:8787",
      token: secret,
      name: "DirectDev",
      workspace: okWs,
      config: directCfgPath,
      maxStartupRetries: 1,
    });
    await directRes.stop();
    assert.equal(fetchCalls, 2);
    globalThis.fetch = async (_, init) => {
      assert.equal(init.redirect, "error");
      return new Response(secret, { status: 403 });
    };
    await assert.rejects(runClient({
      subcommand: "init", url: "https://hub.example.org", token: secret,
      config: path.join(tmpDir, "rejected.json"), maxStartupRetries: 1,
    }), err => err.message.includes("403") && !err.message.includes(secret));
    assertNoSecretLeak(loggedLines.join("\n"), gwToken, "non-interactive console output (gatewayToken)");
    assert.match(loggedLines.join("\n"), /gatewayToken.*完整值已写入配置文件或见 Web 控制台/);

    // 4e. Source guard: client/index.mjs must lazy-load secret-prompt.mjs and must not contain maskToken slicing
    const indexSrc = await fs.readFile(path.join(ROOT, "client", "index.mjs"), "utf-8");
    assert.doesNotMatch(indexSrc, /function\s+maskToken\b/);
    assert.doesNotMatch(indexSrc, /rl\.question\(\s*["']请输入 CLIENT_TOKEN:/);
    assert.match(indexSrc, /import\(["']\.\/secret-prompt\.mjs["']\)/);

    // 4f. Ensure readline instances created by promptFirstRunConfig use historySize: 0 (via source guard + sequential rl test)
    const promptSrc = await fs.readFile(path.join(ROOT, "client", "secret-prompt.mjs"), "utf-8");
    assert.match(promptSrc, /historySize:\s*0/);
    assert.doesNotMatch(promptSrc, /console\.(log|error|warn|info|debug)/);
  } finally {
    globalThis.fetch = origFetch;
    console.log = origLog;
    console.error = origError;
    process.stdout.write = origStdoutWrite;
    await fs.rm(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 }).catch(() => {});
    await fs.rmdir(scratchBase).catch(() => {});
    if (!hadScratchRoot) await fs.rmdir(scratchRoot).catch(() => {});
    if (!hadProjectDir) await fs.rmdir(path.join(ROOT, "project")).catch(() => {});
  }
  console.log("[PASS] first-run zero-echo CLIENT_TOKEN prompt & gatewayToken fragment-free startup banner");
}

async function main() {
  await testDefaultSuiteCoverage();
  await testRepositoryBoundaries();
  await testConsoleSources();
  execFileSync(process.execPath, ["test/helpers/display-transition.mjs"], { cwd: ROOT, stdio: "inherit" });
  await testDomainPolicySingleSourceAndParity();
  testSharedTimeoutCalculations();
  await testVersionAndDocsAccuracy();
  await testStartupLazyLoadAndGrepParity();
  await testHubStopEpochAndRestart();
  await testNode22ApiCompatGate();
  await testFirstRunSecretPromptAndTokenRedaction();
  console.log("ALL MAINTENANCE TESTS PASSED!");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
