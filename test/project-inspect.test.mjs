// Offline integration tests for client/project-inspect.mjs, system_info project_path wiring,
// and shared/protocol.mjs schema (role: integration).
// Temp fixtures strictly isolated under project/_scratch/s5-integration/.
// Runs directly via: node test/project-inspect.test.mjs

import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import { createProjectReader, inspectProject } from "../client/project-inspect.mjs";
import { executeTool, stopToolsSubsystem } from "../client/tools.mjs";
import { COMPACT_TOOLS_SCHEMA, TOOLS_SCHEMA } from "../shared/protocol.mjs";

const ROOT = path.resolve(import.meta.dirname, "..");
const SCRATCH_BASE = path.join(ROOT, "project", "_scratch", "s5-integration");

async function createTempDir(prefix) {
  await fs.mkdir(SCRATCH_BASE, { recursive: true });
  return await fs.mkdtemp(path.join(SCRATCH_BASE, `${prefix}-`));
}

// =========================================================================
// 1. Schema compatibility (TOOLS_SCHEMA & COMPACT_TOOLS_SCHEMA)
// =========================================================================
function testProtocolSchema() {
  assert.equal(COMPACT_TOOLS_SCHEMA.length, 12);
  const fullSys = TOOLS_SCHEMA.find((t) => t.name === "system_info");
  const compactSys = COMPACT_TOOLS_SCHEMA.find((t) => t.name === "system_info");
  assert.ok(fullSys && compactSys);
  assert.equal(fullSys.annotations?.readOnlyHint, true);
  assert.equal(compactSys.annotations?.readOnlyHint, true);
  assert.equal(fullSys.inputSchema?.properties?.project_path?.type, "string");
  assert.equal(compactSys.inputSchema?.properties?.project_path?.type, "string");
  assert.ok(!fullSys.inputSchema?.required?.includes("project_path"));
  const fullBytes = Buffer.byteLength(JSON.stringify(TOOLS_SCHEMA), "utf-8");
  const compactBytes = Buffer.byteLength(JSON.stringify(COMPACT_TOOLS_SCHEMA), "utf-8");
  assert.ok(compactBytes < fullBytes * 0.7, "COMPACT_TOOLS_SCHEMA must stay > 30% smaller");
  console.log("[PASS] 1. system_info protocol schema & compact compatibility");
}

// =========================================================================
// 2. Reader safety boundaries (strict relative paths, UTF-8/BOM, symlinks,
//    hardlinks, worktree .git file, size cap, cancel, timeout, zero leak)
// =========================================================================
async function testProjectReaderBoundaries(tmpDir) {
  const wsDir = path.join(tmpDir, "ws");
  const ceilingDir = path.join(tmpDir, "ws");
  const outsideDir = path.join(tmpDir, "outside");
  const projDir = path.join(wsDir, "app");
  const gitHeadDir = path.join(projDir, ".git", "refs", "heads", "feat");
  const wtDir = path.join(wsDir, "worktree-proj");
  const symProjLink = path.join(wsDir, "sym-proj");
  await fs.mkdir(gitHeadDir, { recursive: true });
  await fs.mkdir(outsideDir, { recursive: true });
  await fs.mkdir(wtDir, { recursive: true });

  const secret = "sk-proj-SUPERSECRET1234567890abcdef";
  await fs.writeFile(path.join(projDir, ".git", "HEAD"), "ref: refs/heads/feat/demo\n", "utf-8");
  await fs.writeFile(path.join(gitHeadDir, "demo"), "1111111111111111111111111111111111111111\n", "utf-8");
  // BOM-prefixed package.json
  await fs.writeFile(
    path.join(projDir, "package.json"),
    Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(JSON.stringify({ scripts: { build: `echo ${secret}` } }), "utf-8")])
  );
  // Worktree .git file (must NOT be followed as directory)
  await fs.writeFile(path.join(wtDir, ".git"), "gitdir: ../outside/realgit\n", "utf-8");
  // Invalid UTF-8 file
  const badUtf8Dir = path.join(wsDir, "bad-utf8");
  await fs.mkdir(badUtf8Dir, { recursive: true });
  await fs.writeFile(path.join(badUtf8Dir, "package.json"), Buffer.from([0xff, 0xfe, 0x00]));
  // Oversized file
  const bigDir = path.join(wsDir, "big-pkg");
  await fs.mkdir(bigDir, { recursive: true });
  await fs.writeFile(path.join(bigDir, "package.json"), " ".repeat(300000), "utf-8");
  // Hardlink file (nlink > 1 must be rejected)
  const hardDir = path.join(wsDir, "hard-pkg");
  await fs.mkdir(hardDir, { recursive: true });
  const hardSrc = path.join(hardDir, "package.json");
  const hardAlias = path.join(hardDir, "package.alias.json");
  await fs.writeFile(hardSrc, "{}", "utf-8");
  let hardCreated = false;
  await fs.link(hardSrc, hardAlias).then(() => { hardCreated = true; }).catch(() => {});
  // Symlinked project dir & symlinked internal file
  let symProjCreated = false;
  if (process.platform === "win32") {
    await fs.symlink(projDir, symProjLink, "junction").then(() => { symProjCreated = true; }).catch(() => {});
  } else {
    await fs.symlink(projDir, symProjLink, "dir").then(() => { symProjCreated = true; }).catch(() => {});
  }
  const symFileDir = path.join(wsDir, "sym-file-pkg");
  await fs.mkdir(symFileDir, { recursive: true });
  const outsidePkg = path.join(outsideDir, "package.json");
  await fs.writeFile(outsidePkg, '{"type":"module"}', "utf-8");
  let symFileCreated = false;
  await fs.symlink(outsidePkg, path.join(symFileDir, "package.json"), "file").then(() => { symFileCreated = true; }).catch(() => {});

  const workspaces = [{ path: wsDir, enabled: true, readOnly: true }];
  const ceilingWorkspaces = [{ path: ceilingDir, enabled: true, readOnly: true }];

  // Valid reads (BOM preserved, ENOENT -> null)
  const { read } = await createProjectReader(projDir, { workspaces, ceilingWorkspaces });
  const bomTxt = await read("package.json", 262144);
  assert.equal(bomTxt?.charCodeAt(0), 0xfeff, "UTF-8 BOM must be preserved");
  assert.equal(await read("package-lock.json", 2097152), null, "Missing file must return null");
  assert.equal((await read(".git/refs/heads/feat/demo", 1024))?.trim(), "1111111111111111111111111111111111111111");

  // Forbidden relative paths rejected without leaking real paths
  for (const badRel of [
    "",
    "../app/package.json",
    "/etc/passwd",
    "C:/Windows/win.ini",
    ".git\\HEAD",
    ".git/config",
    ".git/objects/ab/cd",
    ".git/refs/tags/v1",
    ".git/refs/heads/.hidden",
    ".git/refs/heads/a..b",
    ".git/refs/heads/CON",
    "package.json:ads",
    "other.json",
  ]) {
    await assert.rejects(() => read(badRel, 1024), (err) => {
      assert.ok(!err.message.includes(wsDir), `Must not leak real workspace path for ${badRel}`);
      return true;
    });
  }

  // Worktree .git file throws (not ENOENT null)
  const wtReader = await createProjectReader(wtDir, { workspaces, ceilingWorkspaces });
  await assert.rejects(() => wtReader.read(".git/HEAD", 1024));

  // Invalid UTF-8 throws
  const badUtf8Reader = await createProjectReader(badUtf8Dir, { workspaces, ceilingWorkspaces });
  await assert.rejects(() => badUtf8Reader.read("package.json", 262144));

  // Oversized throws
  const bigReader = await createProjectReader(bigDir, { workspaces, ceilingWorkspaces });
  await assert.rejects(() => bigReader.read("package.json", 262144));

  // Hardlink rejected
  if (hardCreated) {
    const hardReader = await createProjectReader(hardDir, { workspaces, ceilingWorkspaces });
    await assert.rejects(() => hardReader.read("package.json", 262144));
  }

  // Symlinked project directory rejected
  if (symProjCreated) {
    await assert.rejects(() => createProjectReader(symProjLink, { workspaces, ceilingWorkspaces }));
  }

  // Symlinked internal file rejected
  if (symFileCreated) {
    const symFileReader = await createProjectReader(symFileDir, { workspaces, ceilingWorkspaces });
    await assert.rejects(() => symFileReader.read("package.json", 262144));
  }

  // Invalid project_path, outside ceiling, empty ceiling, ADS, sensitive path
  for (const [label, target, ws, ceil] of [
    ["empty string", "", workspaces, ceilingWorkspaces],
    ["whitespace string", "   ", workspaces, ceilingWorkspaces],
    ["null", null, workspaces, ceilingWorkspaces],
    ["number", 123, workspaces, ceilingWorkspaces],
    ["outside workspace", outsideDir, workspaces, ceilingWorkspaces],
    ["empty ceiling", projDir, workspaces, []],
    ["file not dir", path.join(projDir, "package.json"), workspaces, ceilingWorkspaces],
    ["ADS path", `${projDir}:stream`, workspaces, ceilingWorkspaces],
    ["sensitive dir", path.join(wsDir, ".ssh"), workspaces, ceilingWorkspaces],
  ]) {
    await assert.rejects(
      () => createProjectReader(target, { workspaces: ws, ceilingWorkspaces: ceil }),
      (err) => {
        assert.ok(!err.message.includes(wsDir), `Must not leak real path for ${label}`);
        return true;
      },
      `Expected reject for ${label}`
    );
  }

  // Pre-aborted signal rejects with ECANCELLED
  const preAc = new AbortController();
  preAc.abort();
  await assert.rejects(
    () => inspectProject(projDir, { workspaces, ceilingWorkspaces, signal: preAc.signal }),
    (err) => err?.code === "ECANCELLED"
  );

  // Mid-flight cancel / timeout inside inspectProject cannot falsely succeed
  const midAc = new AbortController();
  const abortReader = await createProjectReader(projDir, { workspaces, ceilingWorkspaces, signal: midAc.signal });
  assert.equal("getAbortCode" in abortReader, false, "Unused getAbortCode must be removed");
  midAc.abort();
  await assert.rejects(() => abortReader.read("package.json", 262144), (err) => err?.code === "ECANCELLED");

  // 0-byte file reads cleanly as ""
  const emptyDir = path.join(wsDir, "empty-pkg");
  await fs.mkdir(emptyDir, { recursive: true });
  await fs.writeFile(path.join(emptyDir, "package.json"), "", "utf-8");
  const emptyReader = await createProjectReader(emptyDir, { workspaces, ceilingWorkspaces });
  assert.equal(await emptyReader.read("package.json", 262144), "");

  // Offline stub: UNC / device / drive-relative / out-of-workspace must be rejected BEFORE any fs call
  const origLstat = fs.lstat;
  const origRealpath = fs.realpath;
  const origOpen = fs.open;
  let fsTouched = 0;
  fs.lstat = async (...a) => { fsTouched++; return origLstat.apply(fs, a); };
  fs.realpath = async (...a) => { fsTouched++; return origRealpath.apply(fs, a); };
  fs.open = async (...a) => { fsTouched++; return origOpen.apply(fs, a); };
  try {
    for (const preRejectPath of [
      "\\\\synthetic-host\\share\\app",
      "//synthetic-host/share/app",
      "\\\\.\\C:\\app",
      "\\\\?\\C:\\app",
      "C:relative-app",
      outsideDir,
    ]) {
      await assert.rejects(() => createProjectReader(preRejectPath, { workspaces, ceilingWorkspaces }));
    }
    assert.equal(fsTouched, 0, "Lexical/UNC/device/drive-relative checks must reject before touching filesystem");
  } finally {
    fs.lstat = origLstat;
    fs.realpath = origRealpath;
    fs.open = origOpen;
  }

  // Offline stub: atomic replace (ino change) or hardlink (nlink=2) at post-read lstat(cur) must fail closed
  for (const mode of ["ino-swap", "nlink-bump"]) {
    let targetLstatCount = 0;
    fs.lstat = async (p, ...rest) => {
      const st = await origLstat.call(fs, p, ...rest);
      if (String(p).endsWith("package.json")) {
        targetLstatCount++;
        if (targetLstatCount >= 2) {
          return new Proxy(st, {
            get(target, prop) {
              if (mode === "ino-swap" && prop === "ino") return target.ino + 1n;
              if (mode === "nlink-bump" && prop === "nlink") return 2n;
              const val = Reflect.get(target, prop, target);
              return typeof val === "function" ? val.bind(target) : val;
            },
          });
        }
      }
      return st;
    };
    try {
      const swapReader = await createProjectReader(projDir, { workspaces, ceilingWorkspaces });
      await assert.rejects(
        () => swapReader.read("package.json", 262144),
        (err) => err?.code === "ECONFLICT",
        `Expected ECONFLICT for ${mode}`
      );
    } finally {
      fs.lstat = origLstat;
    }
  }

  console.log("[PASS] 2. project reader boundaries, BOM, symlinks, hardlinks, worktree & cancel");
}

// =========================================================================
// 3. executeTool("system_info") end-to-end wiring (legacy parity, readonly,
//    disableHostCommands, post-await policyInvalidated/abort guard, no leak)
// =========================================================================
async function testExecuteToolSystemInfo(tmpDir) {
  const wsDir = path.join(tmpDir, "e2e-ws");
  const projDir = path.join(wsDir, "my-app");
  const gitDir = path.join(projDir, ".git", "refs", "heads");
  await fs.mkdir(gitDir, { recursive: true });
  const secret = "sk-proj-DO_NOT_ECHO_99999999999999";
  await fs.writeFile(path.join(projDir, ".git", "HEAD"), "ref: refs/heads/main\n", "utf-8");
  await fs.writeFile(path.join(gitDir, "main"), "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n", "utf-8");
  await fs.writeFile(
    path.join(projDir, "package.json"),
    JSON.stringify({
      name: "synth-app",
      dependencies: { depA: "1.0.0" },
      scripts: { build: `node -e "console.log('${secret}')"` },
    }),
    "utf-8"
  );
  await fs.writeFile(
    path.join(projDir, "package-lock.json"),
    JSON.stringify({
      lockfileVersion: 3,
      packages: { "": { dependencies: { depA: "1.0.0" } } },
    }),
    "utf-8"
  );

  const workspaces = [{ path: wsDir, enabled: true, readOnly: true }];
  const baseState = {
    mode: "readonly",
    disableHostCommands: true,
    workspaces,
    localWorkspaces: workspaces,
  };

  // 3a. Omitted project_path -> exact legacy output with NO project field
  const legacyRes = await executeTool("system_info", {}, baseState);
  assert.equal(legacyRes.ok, true);
  const legacyJson = JSON.parse(legacyRes.text);
  assert.equal(Object.prototype.hasOwnProperty.call(legacyJson, "project"), false);
  assert.equal(legacyJson.disableHostCommands, true);

  // 3b. Explicit project_path works in readonly + disableHostCommands=true with zero secret leak
  const projRes = await executeTool("system_info", { project_path: projDir }, baseState);
  assert.equal(projRes.ok, true, projRes.text);
  assert.ok(!projRes.text.includes(secret), "Must never echo script content");
  const projJson = JSON.parse(projRes.text);
  assert.deepEqual(projJson.project?.git, {
    status: "attached",
    branch: "main",
    head: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  });
  assert.deepEqual(projJson.project?.npm, {
    status: "ok",
    scripts: { build: true, test: false, lint: false, typecheck: false },
    lock: "match",
    compared: true,
  });

  // 3c. Explicit invalid project_path (empty/null/outside) MUST return ok:false
  for (const badPath of ["", null, path.join(tmpDir, "missing-outside")]) {
    const badRes = await executeTool("system_info", { project_path: badPath }, baseState);
    assert.equal(badRes.ok, false, `Expected ok:false for project_path=${JSON.stringify(badPath)}`);
    assert.ok(!badRes.text.includes(wsDir), "Error must not leak real workspace path");
  }

  // 3d. Deterministic post-await policyInvalidated & abort guard: must NOT return stale metadata
  let calls = 0;
  const invRes = await executeTool(
    "system_info",
    { project_path: projDir },
    {
      ...baseState,
      getLiveState: () => {
        calls++;
        return {
          mode: "readonly",
          disableHostCommands: true,
          workspaces,
          localWorkspaces: workspaces,
          policyInvalidated: calls >= 2,
        };
      },
    }
  );
  assert.equal(invRes.ok, false, `Expected ok:false when policyInvalidated flips mid-flight, got: ${invRes.text}`);
  assert.ok(!invRes.text.includes("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
  assert.equal(calls, 2, "Must re-read live state synchronously after inspectProject resolves");

  // Mid-flight signal.abort() during project read must NOT return stale metadata
  const midAc = new AbortController();
  const origOpen = fs.open;
  fs.open = async (...openArgs) => {
    const fh = await origOpen.apply(fs, openArgs);
    if (String(openArgs[0]).endsWith("package.json")) midAc.abort();
    return fh;
  };
  let midAbortRes;
  try {
    midAbortRes = await executeTool("system_info", { project_path: projDir }, { ...baseState, signal: midAc.signal });
  } finally {
    fs.open = origOpen;
  }
  assert.equal(midAbortRes.ok, false);
  assert.ok(!midAbortRes.text.includes("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));

  const preAc = new AbortController();
  preAc.abort();
  const abortRes = await executeTool("system_info", { project_path: projDir }, { ...baseState, signal: preAc.signal });
  assert.equal(abortRes.ok, false);
  assert.ok(!abortRes.text.includes("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));

  // 3e. Deterministic mid-flight workspace narrowing must not return stale metadata
  let narrowCalls = 0;
  const narrowRes = await executeTool(
    "system_info",
    { project_path: projDir },
    {
      ...baseState,
      getLiveState: () => {
        narrowCalls++;
        return {
          mode: "readonly",
          disableHostCommands: true,
          workspaces: narrowCalls >= 2 ? [] : workspaces,
          localWorkspaces: workspaces,
          policyInvalidated: false,
        };
      },
    }
  );
  assert.equal(narrowRes.ok, false, `Expected ok:false when workspaces narrow mid-flight, got: ${narrowRes.text}`);
  assert.ok(!narrowRes.text.includes("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));

  // 3e2. Deterministic mid-flight localWorkspaces ceiling narrowing while workspaces stays unchanged
  let ceilCalls = 0;
  const ceilNarrowRes = await executeTool(
    "system_info",
    { project_path: projDir },
    {
      ...baseState,
      getLiveState: () => {
        ceilCalls++;
        return {
          mode: "readonly",
          disableHostCommands: true,
          workspaces,
          localWorkspaces: ceilCalls >= 2 ? [] : workspaces,
          policyInvalidated: false,
        };
      },
    }
  );
  assert.equal(ceilNarrowRes.ok, false, `Expected ok:false when localWorkspaces narrows mid-flight, got: ${ceilNarrowRes.text}`);
  assert.ok(!ceilNarrowRes.text.includes("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));

  // 3f. Timeout rejects with ETIMEOUT (never falsely returns unavailable)
  const origLstat = fs.lstat;
  let fakeClock = false;
  fs.lstat = async (...lstatArgs) => {
    const st = await origLstat.apply(fs, lstatArgs);
    if (!fakeClock && String(lstatArgs[0]).endsWith("package.json")) {
      fakeClock = true;
      await new Promise((r) => setTimeout(r, 150));
    }
    return st;
  };
  try {
    await assert.rejects(
      () => inspectProject(projDir, { workspaces, ceilingWorkspaces: workspaces, timeoutMs: 100 }),
      (err) => err?.code === "ETIMEOUT"
    );
  } finally {
    fs.lstat = origLstat;
  }

  // 3g. Static lazy-load & zero-subprocess guard on client/tools.mjs and client/project-inspect.mjs
  const toolsSrc = await fs.readFile(path.join(ROOT, "client", "tools.mjs"), "utf-8");
  assert.doesNotMatch(toolsSrc, /^import\s+.*project-inspect\.mjs/m);
  assert.match(toolsSrc, /import\("\.\/project-inspect\.mjs"\)/);
  const inspectSrc = await fs.readFile(path.join(ROOT, "client", "project-inspect.mjs"), "utf-8");
  assert.ok(!inspectSrc.includes("child_process"), "project-inspect.mjs must not use child_process");

  // 3h. Also succeeds in auto mode (non-readonly)
  const autoRes = await executeTool("system_info", { project_path: projDir }, { ...baseState, mode: "auto", disableHostCommands: false });
  assert.equal(autoRes.ok, true);
  assert.equal(JSON.parse(autoRes.text).project?.npm?.lock, "match");

  console.log("[PASS] 3. executeTool system_info wiring, readonly/disabled, post-await guard & no leak");
}

async function main() {
  const tmpDir = await createTempDir("run");
  try {
    testProtocolSchema();
    await testProjectReaderBoundaries(tmpDir);
    await testExecuteToolSystemInfo(tmpDir);
    console.log("\nALL PROJECT INSPECT INTEGRATION TESTS PASSED!");
  } finally {
    stopToolsSubsystem();
    await fs.rm(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 }).catch(() => {});
  }
  process.exit(0);
}

main().catch((err) => {
  console.error("\nPROJECT INSPECT INTEGRATION TEST FAILED:", err);
  stopToolsSubsystem();
  process.exit(1);
});
