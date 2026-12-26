// Production factory and isolated helper adapter for builtin_test (engine: project_test).
// - Synchronous factory validates platform (Win x64 Node 24.14+), strict config keys, helper path, root, entry, and files.
// - Executes ONLY via pinned GmhProjectTest.exe outside all workspaces with fixed argv [execPath, String(timeoutMs)],
//   stdin UTF-8 JSON {entry,modules:[{path,source}]} <=256 KiB, empty stdout, and exact ASCII stderr "RESULT <p> <f>\n".
// - Zero fallback to host execution, zero source/path/error leakage, single active test run per process, 10s total budget.

import { spawn as defaultSpawn } from "node:child_process";
import crypto from "node:crypto";
import path from "node:path";
import { parseProjectTaskArgs } from "../shared/project-task.mjs";
import { applyEditSpecToText, executeEditFilesBatch } from "./file-tx.mjs";
import {
  MAX_FILE_BYTES,
  MAX_PAYLOAD_UTF8_BYTES,
  captureProjectSnapshot,
  validateSnapshotSpec,
  verifySameSnapshotBaseline,
} from "./project-test-snapshot.mjs";
import { getEnabledRoots } from "./sandbox.mjs";
import {
  getSafeEnvAndCwd,
  resolveSafeSpawnCwd,
  validateWindowsHelperPath,
  verifyHelperBinary,
} from "./windows-syntax.mjs";

const PROTOCOL_VERSION = "project-test-v1";
const EXPECTED_HELPER_NAME = "GmhProjectTest.exe";
const REQUIRED_KEYS = [
  "enabled",
  "transport",
  "toolPrefix",
  "helperPath",
  "sha256",
  "root",
  "entry",
  "entrySha256",
  "files",
];
const ALLOWED_KEYS = new Set([...REQUIRED_KEYS, "allowTaskGrant", "allowTaskEdits"]);
const SERVER_ID_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/;
const TOOL_PREFIX_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,47}$/;
const SHA256_HEX_RE = /^[0-9a-fA-F]{64}$/;
const RESULT_LINE_RE = /^RESULT (0|[1-9][0-9]{0,4}) (0|[1-9][0-9]{0,4})\n$/;

const MAX_RUN_TIMEOUT_MS = 10_000;
const MIN_RUN_TIMEOUT_MS = 100;
const MAX_TOTAL_CASES = 10_000;
const MAX_PROTOCOL_STDERR_BYTES = 256;
const TERMINATE_GRACE_MS = 500;

let _activeProcessRun = false;
let _testHooks = null;

export function _setProjectTestHooksForTest(hooks) {
  _testHooks = hooks && typeof hooks === "object" ? hooks : null;
}

function getPlatform() {
  return typeof _testHooks?.platform === "string" ? _testHooks.platform : process.platform;
}

function getArch() {
  return typeof _testHooks?.arch === "string" ? _testHooks.arch : process.arch;
}

function getNodeVersion() {
  return typeof _testHooks?.nodeVersion === "string" ? _testHooks.nodeVersion : process.versions.node;
}

function getExecPath() {
  return typeof _testHooks?.execPath === "string" ? _testHooks.execPath : process.execPath;
}

function getSpawnFn() {
  return typeof _testHooks?.spawn === "function" ? _testHooks.spawn : defaultSpawn;
}

function killHelperDirect(child) {
  if (typeof _testHooks?.killTree === "function") {
    _testHooks.killTree(child);
    return;
  }
  try {
    child.kill();
  } catch {}
}

function isPlainObject(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function sha256Hex(str) {
  return crypto.createHash("sha256").update(str, "utf8").digest("hex");
}

function sha256BufHex(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function timingSafePrefixEqual(fullHex, prefixHex) {
  if (typeof fullHex !== "string" || typeof prefixHex !== "string") return false;
  if (prefixHex.length > fullHex.length || (prefixHex.length !== 16 && prefixHex.length !== 64)) return false;
  const a = Buffer.from(fullHex.slice(0, prefixHex.length), "utf8");
  const b = Buffer.from(prefixHex, "utf8");
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function createProjectTestError(code, message) {
  const err = new Error(message);
  err.code = code;
  return err;
}

function parseNodeVersionTuple(ver) {
  const m = /^v?(\d+)\.(\d+)\.(\d+)/.exec(String(ver || ""));
  if (!m) return null;
  return [Number(m[1]), Number(m[2]), Number(m[3])];
}

function isSupportedRuntime() {
  if (getPlatform() !== "win32" || getArch() !== "x64") return false;
  const v = parseNodeVersionTuple(getNodeVersion());
  if (!v) return false;
  return v[0] > 24 || (v[0] === 24 && v[1] >= 14);
}

function assertValidLiveState(getLiveState, expectedSigs = null, { requireAuto = false } = {}) {
  if (typeof getLiveState !== "function") {
    throw createProjectTestError("EPOLICY", "Live policy getter is required.");
  }
  let live;
  try {
    live = getLiveState();
  } catch {
    throw createProjectTestError("EPOLICY", "Failed to read live policy state.");
  }
  if (!isPlainObject(live)) {
    throw createProjectTestError("EPOLICY", "Live policy state is invalid.");
  }
  if (requireAuto) {
    if (live.mode !== "auto") {
      throw createProjectTestError("EPOLICY", "Project task edits are only allowed in auto mode.");
    }
  } else if (live.mode !== "auto" && live.mode !== "bypass") {
    throw createProjectTestError("EPOLICY", "Project test execution is blocked in current mode.");
  }
  if (live.disableHostCommands !== false || live.policyInvalidated !== false || live.automationStopped !== false) {
    throw createProjectTestError("EPOLICY", "Project test execution is blocked by live policy.");
  }
  if (!Array.isArray(live.workspaces) || !Array.isArray(live.localWorkspaces)) {
    throw createProjectTestError("EPOLICY", "Live workspace policy is missing.");
  }
  const wsRoots = getEnabledRoots(live.workspaces);
  const ceilRoots = getEnabledRoots(live.localWorkspaces);
  if (!wsRoots.length || !ceilRoots.length) {
    throw createProjectTestError("EPOLICY", "No enabled workspace directories available.");
  }
  const wsSig = JSON.stringify(wsRoots);
  const ceilSig = JSON.stringify(ceilRoots);
  if (expectedSigs && (wsSig !== expectedSigs.wsSig || ceilSig !== expectedSigs.ceilSig)) {
    throw createProjectTestError("EPOLICY", "Workspace policy changed during project test.");
  }
  return { live, wsSig, ceilSig };
}

function interpretProjectTestProtocol(exitCode, rawStderr, sawStdout, maxBufferExceeded) {
  if (sawStdout) {
    throw createProjectTestError("EPROTOCOL", "Project test helper violated protocol: unexpected stdout.");
  }
  if (maxBufferExceeded) {
    throw createProjectTestError("EPROTOCOL", "Project test helper exceeded protocol output limit.");
  }
  if (exitCode === 3) {
    throw createProjectTestError("ETIMEOUT", "Project test timed out.");
  }
  if (exitCode === 2) {
    throw createProjectTestError("EINFRA", "Project test helper reported infrastructure error.");
  }
  if (exitCode !== 0 && exitCode !== 1) {
    throw createProjectTestError("EPROTOCOL", "Project test helper exited unexpectedly.");
  }
  const m = RESULT_LINE_RE.exec(rawStderr);
  if (!m) {
    throw createProjectTestError("EPROTOCOL", "Project test helper violated result protocol.");
  }
  const passed = Number(m[1]);
  const failed = Number(m[2]);
  const total = passed + failed;
  if (!Number.isSafeInteger(total) || total < 1 || total > MAX_TOTAL_CASES) {
    throw createProjectTestError("EPROTOCOL", "Project test helper returned invalid test counts.");
  }
  if (exitCode === 0 && failed !== 0) {
    throw createProjectTestError("EPROTOCOL", "Project test helper reported exit 0 with failed tests.");
  }
  if (exitCode === 1 && failed < 1) {
    throw createProjectTestError("EPROTOCOL", "Project test helper reported exit 1 with zero failures.");
  }
  return {
    status: exitCode === 0 ? "passed" : "failed",
    passed,
    failed,
  };
}

function mapSnapshotError(err) {
  const code = typeof err?.code === "string" ? err.code : "ESNAPSHOT";
  switch (code) {
    case "ECANCELLED":
      return createProjectTestError("ECANCELLED", "Project test cancelled.");
    case "ETIMEOUT":
      return createProjectTestError("ETIMEOUT", "Project test timed out.");
    case "EPOLICY":
      return createProjectTestError("EPOLICY", "Project test execution is blocked by live policy.");
    case "EHASHMISMATCH":
      return createProjectTestError("ESNAPSHOT", "Entry test file hash mismatch.");
    case "EFBIG":
      return createProjectTestError("ESNAPSHOT", "Project test snapshot exceeded size limit.");
    case "EINVALID_UTF8":
      return createProjectTestError("ESNAPSHOT", "Project test module is not valid UTF-8.");
    case "ECONFLICT":
      return createProjectTestError("ESNAPSHOT", "Project test file changed during snapshot capture.");
    default:
      return createProjectTestError("ESNAPSHOT", "Project test snapshot validation failed.");
  }
}

export function createProjectTestServer(serverId, raw) {
  if (!isSupportedRuntime()) {
    throw createProjectTestError("EUNSUPPORTED", "project_test requires Windows x64 with Node 24.14 or newer.");
  }
  if (typeof serverId !== "string" || !SERVER_ID_RE.test(serverId)) {
    throw createProjectTestError("EBADCONFIG", "project_test serverId is invalid.");
  }
  if (!isPlainObject(raw)) {
    throw createProjectTestError("EBADCONFIG", "project_test config must be a plain object.");
  }
  const ownKeys = Reflect.ownKeys(raw);
  for (const key of ownKeys) {
    if (typeof key !== "string" || !ALLOWED_KEYS.has(key)) {
      throw createProjectTestError("EBADCONFIG", "project_test config contains unexpected field.");
    }
  }
  for (const reqKey of REQUIRED_KEYS) {
    if (!Object.prototype.hasOwnProperty.call(raw, reqKey)) {
      throw createProjectTestError("EBADCONFIG", "project_test config is missing required field.");
    }
  }
  if (typeof raw.enabled !== "boolean") {
    throw createProjectTestError("EBADCONFIG", "project_test.enabled must be a boolean.");
  }
  if (raw.transport !== "builtin_test") {
    throw createProjectTestError("EBADCONFIG", "project_test.transport must be 'builtin_test'.");
  }
  if (typeof raw.toolPrefix !== "string" || !TOOL_PREFIX_RE.test(raw.toolPrefix)) {
    throw createProjectTestError("EBADCONFIG", "project_test.toolPrefix is invalid.");
  }
  let allowTaskGrant = false;
  if (Object.prototype.hasOwnProperty.call(raw, "allowTaskGrant")) {
    if (typeof raw.allowTaskGrant !== "boolean") {
      throw createProjectTestError("EBADCONFIG", "project_test.allowTaskGrant must be a boolean.");
    }
    allowTaskGrant = raw.allowTaskGrant;
  }
  let allowTaskEdits = false;
  if (Object.prototype.hasOwnProperty.call(raw, "allowTaskEdits")) {
    if (typeof raw.allowTaskEdits !== "boolean") {
      throw createProjectTestError("EBADCONFIG", "project_test.allowTaskEdits must be a boolean.");
    }
    allowTaskEdits = raw.allowTaskEdits;
  }

  let helperPath;
  try {
    helperPath = validateWindowsHelperPath(raw.helperPath, EXPECTED_HELPER_NAME, "project_test.helperPath");
  } catch {
    throw createProjectTestError("EBADCONFIG", "project_test.helperPath is invalid.");
  }
  if (typeof raw.sha256 !== "string" || !SHA256_HEX_RE.test(raw.sha256)) {
    throw createProjectTestError("EBADCONFIG", "project_test.sha256 must be 64 hexadecimal characters.");
  }
  const helperSha256 = raw.sha256.toLowerCase();

  if (typeof raw.entrySha256 !== "string" || !SHA256_HEX_RE.test(raw.entrySha256)) {
    throw createProjectTestError("EBADCONFIG", "project_test.entrySha256 must be 64 hexadecimal characters.");
  }
  const entrySha256 = raw.entrySha256.toLowerCase();

  let snapshotSpec;
  try {
    snapshotSpec = validateSnapshotSpec({
      root: raw.root,
      entry: raw.entry,
      entrySha256,
      files: raw.files,
    });
  } catch {
    throw createProjectTestError("EBADCONFIG", "project_test scope configuration is invalid.");
  }
  if (allowTaskEdits && snapshotSpec.files.length === 0) {
    throw createProjectTestError("EBADCONFIG", "project_test.allowTaskEdits requires non-empty files.");
  }

  const execPath = getExecPath();
  if (typeof execPath !== "string" || !execPath || !path.win32.isAbsolute(execPath)) {
    throw createProjectTestError("EUNSUPPORTED", "Current Node executable path is not absolute.");
  }
  const normalizedExecPath = path.win32.resolve(execPath);
  const nodeVersion = getNodeVersion();

  const identityPayload = JSON.stringify([
    PROTOCOL_VERSION,
    normalizedExecPath,
    nodeVersion,
    serverId,
    raw.enabled,
    "builtin_test",
    raw.toolPrefix,
    helperPath,
    helperSha256,
    snapshotSpec.root,
    snapshotSpec.entry,
    snapshotSpec.entrySha256,
    snapshotSpec.files,
    allowTaskGrant,
  ]);
  const originalName = `run_${sha256Hex(identityPayload).slice(0, 24)}`;
  const projectScope = snapshotSpec.projectScope;
  const helperConfig = Object.freeze({ helperPath, sha256: helperSha256 });
  const frozenSpec = Object.freeze({
    root: snapshotSpec.root,
    entry: snapshotSpec.entry,
    entrySha256: snapshotSpec.entrySha256,
    files: Object.freeze([...snapshotSpec.files]),
  });
  const enabled = raw.enabled;

  let stopped = false;
  let activeAbort = null;
  let activeChild = null;
  let activePromise = null;

  const stop = async () => {
    stopped = true;
    if (activeAbort) {
      try {
        activeAbort.abort();
      } catch {}
    }
    if (activeChild) {
      killHelperDirect(activeChild);
    }
    if (activePromise) {
      await activePromise.catch(() => {});
    }
  };

  const runHelperWithGuards = async (payloadBuf, { checkGuards, runAc, deadlineMonoMs }) => {
    const postSnapState = checkGuards();
    const helperRes = await verifyHelperBinary(
      helperConfig,
      postSnapState.live.workspaces,
      postSnapState.live.localWorkspaces,
      deadlineMonoMs,
      runAc.signal,
      { requireSingleLink: true }
    );
    if (!helperRes.ok) {
      if (helperRes.cancelled || runAc.signal.aborted) {
        throw createProjectTestError("ECANCELLED", "Project test cancelled.");
      }
      if (helperRes.timedOut || performance.now() >= deadlineMonoMs) {
        throw createProjectTestError("ETIMEOUT", "Project test timed out.");
      }
      throw createProjectTestError("EHELPER", "Project test helper verification failed.");
    }

    checkGuards();
    const { env, cwdCandidate } = getSafeEnvAndCwd(helperConfig.helperPath);
    const safeCwd = await resolveSafeSpawnCwd(
      cwdCandidate,
      path.win32.dirname(helperConfig.helperPath),
      helperRes.boundaryRoots
    );
    checkGuards();

    const launchRemainingMs = Math.floor(deadlineMonoMs - performance.now());
    if (launchRemainingMs < MIN_RUN_TIMEOUT_MS) {
      throw createProjectTestError("ETIMEOUT", "Project test timed out.");
    }
    const helperTimeoutMs = Math.min(MAX_RUN_TIMEOUT_MS, launchRemainingMs);
    const spawnFn = getSpawnFn();
    checkGuards();

    const result = await new Promise((resolve, reject) => {
      let settled = false;
      let timedOut = false;
      let cancelled = false;
      let sawStdout = false;
      let maxBufferExceeded = false;
      let stdinFinished = false;
      let stdinError = false;
      let stdinWriteThrew = false;
      let stdoutError = false;
      let stderrError = false;
      let terminateReason = "";
      let errBytes = 0;
      const errChunks = [];
      let timer = null;
      let terminateTimer = null;

      let child;
      try {
        child = spawnFn(helperConfig.helperPath, [normalizedExecPath, String(helperTimeoutMs)], {
          cwd: safeCwd,
          shell: false,
          windowsHide: true,
          detached: false,
          stdio: ["pipe", "pipe", "pipe"],
          env,
        });
      } catch {
        reject(createProjectTestError("EINFRA", "Failed to start project test helper."));
        return;
      }
      activeChild = child;

      const cleanup = () => {
        if (timer) {
          clearTimeout(timer);
          timer = null;
        }
        if (terminateTimer) {
          clearTimeout(terminateTimer);
          terminateTimer = null;
        }
        runAc.signal.removeEventListener("abort", onAbort);
        if (activeChild === child) activeChild = null;
      };

      const doneOk = (val) => {
        if (settled) return;
        settled = true;
        cleanup();
        resolve(val);
      };

      const doneErr = (err) => {
        if (settled) return;
        settled = true;
        cleanup();
        reject(err);
      };

      const finishFromTerminateReason = () => {
        try { child.stdin?.destroy?.(); } catch {}
        try { child.stdout?.destroy?.(); } catch {}
        try { child.stderr?.destroy?.(); } catch {}
        if (stopped) {
          doneErr(createProjectTestError("ESTOPPED", "Project test runner is stopped."));
          return;
        }
        if (cancelled || runAc.signal.aborted || terminateReason === "cancelled") {
          doneErr(createProjectTestError("ECANCELLED", "Project test cancelled."));
          return;
        }
        if (timedOut || terminateReason === "timeout") {
          doneErr(createProjectTestError("ETIMEOUT", "Project test timed out."));
          return;
        }
        if (maxBufferExceeded || terminateReason === "max_buffer") {
          doneErr(createProjectTestError("EPROTOCOL", "Project test helper exceeded protocol output limit."));
          return;
        }
        if (sawStdout || terminateReason === "stdout_protocol") {
          doneErr(createProjectTestError("EPROTOCOL", "Project test helper violated protocol: unexpected stdout."));
          return;
        }
        doneErr(createProjectTestError("EINFRA", "Project test helper stdio or termination failure."));
      };

      const triggerTerminate = (reason) => {
        if (settled) return;
        if (!terminateReason || reason === "cancelled" || (reason === "timeout" && terminateReason !== "cancelled")) {
          terminateReason = reason;
        }
        killHelperDirect(child);
        if (!terminateTimer) {
          terminateTimer = setTimeout(finishFromTerminateReason, TERMINATE_GRACE_MS);
        }
      };

      const onAbort = () => {
        cancelled = true;
        triggerTerminate("cancelled");
      };

      if (runAc.signal.aborted) {
        onAbort();
      } else {
        runAc.signal.addEventListener("abort", onAbort, { once: true });
      }

      const killDelayMs = Math.max(0, Math.ceil(deadlineMonoMs - performance.now()));
      timer = setTimeout(() => {
        timedOut = true;
        triggerTerminate("timeout");
      }, killDelayMs);

      child.stdin?.on("finish", () => {
        stdinFinished = true;
      });
      child.stdin?.on("error", () => {
        stdinError = true;
        triggerTerminate("stdio_error");
      });
      child.stdout?.on("error", () => {
        stdoutError = true;
        triggerTerminate("stdio_error");
      });
      child.stderr?.on("error", () => {
        stderrError = true;
        triggerTerminate("stdio_error");
      });

      child.stdout?.on("data", (chunk) => {
        if (chunk && chunk.length > 0) {
          sawStdout = true;
          triggerTerminate("stdout_protocol");
        }
      });

      child.stderr?.on("data", (chunk) => {
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        if (buf.length === 0) return;
        const remain = MAX_PROTOCOL_STDERR_BYTES - errBytes;
        if (remain <= 0 || buf.length > remain) {
          if (remain > 0) {
            errChunks.push(buf.subarray(0, remain));
            errBytes = MAX_PROTOCOL_STDERR_BYTES;
          }
          maxBufferExceeded = true;
          triggerTerminate("max_buffer");
        } else {
          errChunks.push(buf);
          errBytes += buf.length;
        }
      });

      child.on("error", () => {
        if (stopped) {
          doneErr(createProjectTestError("ESTOPPED", "Project test runner is stopped."));
          return;
        }
        if (cancelled || runAc.signal.aborted) {
          doneErr(createProjectTestError("ECANCELLED", "Project test cancelled."));
          return;
        }
        if (timedOut || performance.now() >= deadlineMonoMs) {
          doneErr(createProjectTestError("ETIMEOUT", "Project test timed out."));
          return;
        }
        doneErr(createProjectTestError("EINFRA", "Project test helper process error."));
      });

      child.on("close", (code) => {
        if (stopped) {
          doneErr(createProjectTestError("ESTOPPED", "Project test runner is stopped."));
          return;
        }
        if (cancelled || runAc.signal.aborted) {
          doneErr(createProjectTestError("ECANCELLED", "Project test cancelled."));
          return;
        }
        if (timedOut || performance.now() >= deadlineMonoMs) {
          doneErr(createProjectTestError("ETIMEOUT", "Project test timed out."));
          return;
        }
        if (stdoutError || stderrError) {
          doneErr(createProjectTestError("EINFRA", "Project test helper stdio stream error."));
          return;
        }
        if (sawStdout) {
          doneErr(createProjectTestError("EPROTOCOL", "Project test helper violated protocol: unexpected stdout."));
          return;
        }
        if (maxBufferExceeded) {
          doneErr(createProjectTestError("EPROTOCOL", "Project test helper exceeded protocol output limit."));
          return;
        }
        if (stdinWriteThrew || stdinError) {
          doneErr(createProjectTestError("EINFRA", "Failed writing snapshot payload to project test helper stdin."));
          return;
        }
        const numCode = typeof code === "number" ? code : -1;
        const writeComplete = stdinFinished || Boolean(child.stdin?.writableFinished);
        if ((numCode === 0 || numCode === 1) && !writeComplete) {
          doneErr(createProjectTestError("EINFRA", "Project test helper exited before stdin write finished."));
          return;
        }
        const rawStderr = Buffer.concat(errChunks).toString("latin1");
        try {
          doneOk(interpretProjectTestProtocol(numCode, rawStderr, sawStdout, maxBufferExceeded));
        } catch (err) {
          doneErr(err);
        }
      });

      if (!cancelled && !timedOut && !stopped && !runAc.signal.aborted) {
        try {
          child.stdin?.end(payloadBuf);
        } catch {
          stdinWriteThrew = true;
          triggerTerminate("stdio_error");
        }
      }
    });

    checkGuards();
    return result;
  };

  const withExclusiveRun = async ({ signal, getLiveState, requireAuto }, fn) => {
    if (stopped) {
      throw createProjectTestError("ESTOPPED", "Project test runner is stopped.");
    }
    if (!enabled) {
      throw createProjectTestError("EBADCONFIG", "Project test server is disabled.");
    }
    if (signal?.aborted) {
      throw createProjectTestError("ECANCELLED", "Project test cancelled.");
    }
    if (_activeProcessRun) {
      throw createProjectTestError("EBUSY", "Another project test run is already active.");
    }

    const initial = assertValidLiveState(getLiveState, null, { requireAuto });
    const initialSigs = { wsSig: initial.wsSig, ceilSig: initial.ceilSig };
    const deadlineMonoMs = performance.now() + MAX_RUN_TIMEOUT_MS;

    const runAc = new AbortController();
    const onExternalAbort = () => runAc.abort();
    if (signal) {
      if (signal.aborted) runAc.abort();
      else signal.addEventListener("abort", onExternalAbort, { once: true });
    }

    const checkGuards = () => {
      if (stopped) throw createProjectTestError("ESTOPPED", "Project test runner is stopped.");
      if (runAc.signal.aborted || signal?.aborted) throw createProjectTestError("ECANCELLED", "Project test cancelled.");
      if (performance.now() >= deadlineMonoMs) throw createProjectTestError("ETIMEOUT", "Project test timed out.");
      return assertValidLiveState(getLiveState, initialSigs, { requireAuto });
    };

    let releaseRun;
    const settledPromise = new Promise((res) => {
      releaseRun = res;
    });
    _activeProcessRun = true;
    activeAbort = runAc;
    activePromise = settledPromise;

    try {
      return await fn({ initial, runAc, deadlineMonoMs, checkGuards });
    } finally {
      if (signal) {
        signal.removeEventListener("abort", onExternalAbort);
      }
      activeChild = null;
      activeAbort = null;
      activePromise = null;
      _activeProcessRun = false;
      releaseRun();
    }
  };

  const mapCommitError = (txErr) => {
    const code = typeof txErr?.code === "string" ? txErr.code : "";
    if (txErr?.meta && typeof txErr.meta === "object") {
      if (txErr.meta.rolledBack === true) {
        if (code === "ESTOPPED") return createProjectTestError("ESTOPPED", "Project task runner is stopped.");
        if (code === "ECANCELLED") return createProjectTestError("ECANCELLED", "Project task cancelled.");
        if (code === "ETIMEOUT") return createProjectTestError("ETIMEOUT", "Project task timed out.");
        if (code === "EPOLICY") return createProjectTestError("EPOLICY", "Project task execution is blocked by live policy.");
        if (txErr.meta.conflict) {
          return createProjectTestError("ECONFLICT", "Project task commit aborted and rolled back due to target conflict.");
        }
        return createProjectTestError("ETX_ROLLED_BACK", "Project task commit aborted; changes were rolled back.");
      }
      return createProjectTestError(
        "ETX_UNCERTAIN",
        "Project task commit state is uncertain; inspect checkpoints before retrying."
      );
    }
    if (code === "ESTOPPED") return createProjectTestError("ESTOPPED", "Project task runner is stopped.");
    if (code === "ECANCELLED") return createProjectTestError("ECANCELLED", "Project task cancelled.");
    if (code === "ETIMEOUT") return createProjectTestError("ETIMEOUT", "Project task timed out.");
    if (code === "EPOLICY") return createProjectTestError("EPOLICY", "Project task execution is blocked by live policy.");
    if (code === "ECONFLICT") return createProjectTestError("ECONFLICT", "Project task target changed before commit.");
    const msg = String(txErr?.message || "");
    if (msg.includes("[PREFLIGHT]")) {
      return createProjectTestError("EPREFLIGHT", "Project task preflight check failed.");
    }
    if (msg.includes("[READ-ONLY LOCKED]")) {
      return createProjectTestError("EPOLICY", "Project task execution is blocked by live policy.");
    }
    if (msg.includes("CAS conflict")) {
      return createProjectTestError("ECAS", "Project task CAS check failed.");
    }
    return createProjectTestError("EINFRA", "Project task commit failed before writing.");
  };

  const buildCandidatePayload = (baseline, parsedArgs) => {
    const entryByPath = new Map();
    const indexByPath = new Map();
    const candidateModules = baseline.snapshot.modules.map((m, idx) => {
      indexByPath.set(m.path, idx);
      return { path: m.path, source: m.source };
    });
    for (const fe of baseline.fileEntries) {
      entryByPath.set(fe.path, fe);
    }

    const editPlan = [];
    for (const item of parsedArgs.files) {
      const baseEntry = entryByPath.get(item.path);
      const modIdx = indexByPath.get(item.path);
      if (!baseEntry || modIdx === undefined || item.path === frozenSpec.entry) {
        throw createProjectTestError("EBADARGS", "Project task target path is not editable.");
      }
      if (!timingSafePrefixEqual(baseEntry.sha256, item.expected_sha256)) {
        throw createProjectTestError("ECAS", "Project task expected_sha256 does not match current file.");
      }
      const prevSource = candidateModules[modIdx].source;
      let applied;
      try {
        applied = applyEditSpecToText(
          prevSource,
          { target: item.target, replacement: item.replacement },
          item.path,
          MAX_FILE_BYTES
        );
      } catch {
        throw createProjectTestError("EBADARGS", "Project task edit did not match uniquely or exceeded limits.");
      }
      if (applied.matchCount !== 1 || applied.next === prevSource) {
        throw createProjectTestError("EBADARGS", "Project task edit must produce a single unique change.");
      }
      const nextBuf = Buffer.from(applied.next, "utf-8");
      if (nextBuf.length > MAX_FILE_BYTES || !Buffer.from(nextBuf.toString("utf-8"), "utf-8").equals(nextBuf)) {
        throw createProjectTestError("EBADARGS", "Project task edit result exceeded size or UTF-8 limits.");
      }
      candidateModules[modIdx] = { path: item.path, source: applied.next };
      editPlan.push({
        rawPath: baseEntry.fullPath,
        expectedFilePath: baseEntry.fullPath,
        expectedIdentity: baseEntry.stat,
        expectedPrevSha256: baseEntry.sha256,
        expectedNextSha256: sha256BufHex(nextBuf),
        target: item.target,
        replacement: item.replacement,
      });
    }

    const candidateSnapshot = {
      entry: baseline.snapshot.entry,
      modules: candidateModules,
    };
    const candidatePayloadBuf = Buffer.from(JSON.stringify(candidateSnapshot), "utf-8");
    if (candidatePayloadBuf.length > MAX_PAYLOAD_UTF8_BYTES) {
      throw createProjectTestError("EBADARGS", "Project task candidate exceeded payload size limit.");
    }
    return { candidatePayloadBuf, editPlan };
  };

  const run = async ({ signal = null, getLiveState = null } = {}) =>
    await withExclusiveRun({ signal, getLiveState, requireAuto: false }, async ({ runAc, deadlineMonoMs, checkGuards }) => {
      checkGuards();
      const snapBudget = Math.floor(deadlineMonoMs - performance.now());
      if (snapBudget < MIN_RUN_TIMEOUT_MS) {
        throw createProjectTestError("ETIMEOUT", "Project test timed out.");
      }

      // Capture snapshot BEFORE verifying helper binary so helper hashing runs once immediately before spawn.
      let captured;
      try {
        captured = await captureProjectSnapshot(frozenSpec, {
          signal: runAc.signal,
          timeoutMs: snapBudget,
          getLiveState,
          _fs: _testHooks?.fs || null,
        });
      } catch (err) {
        if (stopped) throw createProjectTestError("ESTOPPED", "Project test runner is stopped.");
        throw mapSnapshotError(err);
      }

      return await runHelperWithGuards(captured.payloadBuf, { checkGuards, runAc, deadlineMonoMs });
    });

  const runTask = async ({ args = null, signal = null, getLiveState = null, checkpointsDir = "" } = {}) => {
    if (stopped) {
      throw createProjectTestError("ESTOPPED", "Project test runner is stopped.");
    }
    if (!enabled) {
      throw createProjectTestError("EBADCONFIG", "Project test server is disabled.");
    }
    if (!allowTaskEdits) {
      throw createProjectTestError("EBADCONFIG", "Task edits are not enabled for this project_test server.");
    }
    const parsedArgs = parseProjectTaskArgs(args, projectScope);
    if (!parsedArgs) {
      throw createProjectTestError("EBADARGS", "Project task arguments are invalid.");
    }
    if (typeof checkpointsDir !== "string" || !checkpointsDir.trim()) {
      throw createProjectTestError("EINFRA", "Checkpoints directory is not configured.");
    }

    return await withExclusiveRun(
      { signal, getLiveState, requireAuto: true },
      async ({ initial, runAc, deadlineMonoMs, checkGuards }) => {
        checkGuards();
        const snapBudget = Math.floor(deadlineMonoMs - performance.now());
        if (snapBudget < MIN_RUN_TIMEOUT_MS) {
          throw createProjectTestError("ETIMEOUT", "Project test timed out.");
        }

        let baseline;
        try {
          baseline = await captureProjectSnapshot(frozenSpec, {
            signal: runAc.signal,
            timeoutMs: snapBudget,
            getLiveState,
            _fs: _testHooks?.fs || null,
          });
        } catch (err) {
          if (stopped) throw createProjectTestError("ESTOPPED", "Project test runner is stopped.");
          throw mapSnapshotError(err);
        }

        checkGuards();
        const { candidatePayloadBuf, editPlan } = buildCandidatePayload(baseline, parsedArgs);

        const helperResult = await runHelperWithGuards(candidatePayloadBuf, { checkGuards, runAc, deadlineMonoMs });
        if (helperResult.status === "failed") {
          return {
            status: "failed",
            passed: helperResult.passed,
            failed: helperResult.failed,
          };
        }

        // Re-verify full manifest snapshot, original hashes, and file identities after passing test.
        checkGuards();
        const recheckBudget = Math.floor(deadlineMonoMs - performance.now());
        if (recheckBudget < MIN_RUN_TIMEOUT_MS) {
          throw createProjectTestError("ETIMEOUT", "Project test timed out.");
        }
        let rechecked;
        try {
          rechecked = await captureProjectSnapshot(frozenSpec, {
            signal: runAc.signal,
            timeoutMs: recheckBudget,
            getLiveState,
            _fs: _testHooks?.fs || null,
          });
        } catch (err) {
          if (stopped) throw createProjectTestError("ESTOPPED", "Project test runner is stopped.");
          throw mapSnapshotError(err);
        }
        if (!verifySameSnapshotBaseline(baseline, rechecked)) {
          throw createProjectTestError("ECONFLICT", "Project files changed during test execution.");
        }

        const postTestState = checkGuards();
        const batchArgs = {
          files: editPlan.map((e) => ({
            path: e.rawPath,
            expected_sha256: e.expectedPrevSha256,
            target: e.target,
            replacement: e.replacement,
          })),
        };
        const taskGuard = {
          assertAllowed: () => {
            checkGuards();
          },
          entries: editPlan.map((e) => ({
            expectedFilePath: e.expectedFilePath,
            expectedIdentity: e.expectedIdentity,
            expectedPrevSha256: e.expectedPrevSha256,
            expectedNextSha256: e.expectedNextSha256,
          })),
          assertManifestUnchanged: async () => {
            checkGuards();
            const rem = Math.floor(deadlineMonoMs - performance.now());
            if (rem <= 0) throw createProjectTestError("ETIMEOUT", "Project test timed out.");
            let snapNow;
            try {
              snapNow = await captureProjectSnapshot(frozenSpec, {
                signal: runAc.signal,
                timeoutMs: rem,
                getLiveState,
                _fs: _testHooks?.fs || null,
              });
            } catch (err) {
              if (stopped) throw createProjectTestError("ESTOPPED", "Project test runner is stopped.");
              throw mapSnapshotError(err);
            }
            if (!verifySameSnapshotBaseline(baseline, snapNow)) {
              throw createProjectTestError("ECONFLICT", "Project files changed before commit.");
            }
          },
        };

        const txState = {
          checkpointsDir: checkpointsDir.trim(),
          workspaces: postTestState.live.workspaces,
          localWorkspaces: postTestState.live.localWorkspaces,
          disableHostCommands: false,
          signal: runAc.signal,
          getLiveState,
          ...(initial.live.preflightEdits !== undefined ? { preflightEdits: initial.live.preflightEdits } : {}),
          ...(initial.live.windowsSyntaxCheck !== undefined ? { windowsSyntaxCheck: initial.live.windowsSyntaxCheck } : {}),
          _taskGuard: taskGuard,
        };

        let txRes;
        try {
          txRes = await executeEditFilesBatch(batchArgs, txState, {
            runShell: async () => {
              throw createProjectTestError("EPOLICY", "Shell verification is forbidden in project task edits.");
            },
          });
        } catch (txErr) {
          throw mapCommitError(txErr);
        }

        if (!txRes?.ok) {
          throw createProjectTestError(
            "ETX_UNCERTAIN",
            "Project task commit state is uncertain; inspect checkpoints before retrying."
          );
        }
        try {
          checkGuards();
        } catch {
          throw createProjectTestError(
            "ETX_UNCERTAIN",
            "Project task committed before policy or cancellation change; inspect checkpoints."
          );
        }
        return {
          status: "passed",
          passed: helperResult.passed,
          failed: helperResult.failed,
        };
      }
    );
  };

  return {
    originalName,
    projectScope,
    run,
    stop,
    runTask,
  };
}
