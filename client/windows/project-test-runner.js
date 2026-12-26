"use strict";

// Trusted runner embedded into GmhProjectTest.exe.
// Expects global const __GMH_B64__ (strictly validated base64 JSON { entry, modules: [{ path, source }] }).
// Registers synchronous in-memory module hooks for custom gmh-mem:/// URLs only.
// Allows ONLY node:test, node:assert, node:assert/strict, and explicit relative edges in modules.

const { registerHooks } = require("node:module");

const ALLOWED_BUILTINS = new Set(["node:test", "node:assert", "node:assert/strict"]);
const SCHEME_PREFIX = "gmh-mem:///";

function failRunner() {
  try {
    process.stderr.write("RUNNER_ERR\n");
  } catch {}
  process.exitCode = 2;
}

try {
  const payload = JSON.parse(Buffer.from(__GMH_B64__, "base64").toString("utf8"));
  if (!payload || typeof payload !== "object" || typeof payload.entry !== "string" || !Array.isArray(payload.modules)) {
    throw new Error("INVALID_PAYLOAD");
  }

  const modules = new Map();
  const formats = new Map();
  for (const mod of payload.modules) {
    const url = SCHEME_PREFIX + mod.path;
    modules.set(url, mod.source);
    formats.set(url, mod.path.endsWith(".cjs") ? "commonjs" : "module");
  }

  const entryUrl = SCHEME_PREFIX + payload.entry;
  if (!modules.has(entryUrl)) {
    throw new Error("MISSING_ENTRY");
  }

  let entryPending = true;

  registerHooks({
    resolve(specifier, context, nextResolve) {
      if (typeof specifier !== "string" || specifier.length === 0 || specifier.includes("\0")) {
        throw Object.assign(new Error("BLOCKED"), { code: "ERR_MODULE_BLOCKED" });
      }
      if (ALLOWED_BUILTINS.has(specifier)) {
        return nextResolve(specifier, context);
      }
      if (entryPending && !modules.has(context.parentURL) && specifier === entryUrl) {
        entryPending = false;
        return { url: specifier, shortCircuit: true };
      }
      if (
        context.parentURL &&
        modules.has(context.parentURL) &&
        (specifier.startsWith("./") || specifier.startsWith("../")) &&
        !specifier.includes("?") &&
        !specifier.includes("#") &&
        !specifier.includes("\\") &&
        !specifier.includes("%")
      ) {
        const resolved = new URL(specifier, context.parentURL).href;
        if (resolved.startsWith(SCHEME_PREFIX) && modules.has(resolved)) {
          return { url: resolved, shortCircuit: true };
        }
      }
      throw Object.assign(new Error("BLOCKED"), { code: "ERR_MODULE_BLOCKED" });
    },
    load(url, context, nextLoad) {
      if (ALLOWED_BUILTINS.has(url)) {
        return nextLoad(url, context);
      }
      if (modules.has(url)) {
        return { format: formats.get(url), source: modules.get(url), shortCircuit: true };
      }
      throw Object.assign(new Error("BLOCKED"), { code: "ERR_LOAD_BLOCKED" });
    },
  });

  const nodeTest = require("node:test");
  let sawExecutedTest = false;
  // Casual spoof guard: rejects scripts that print fake TAP without executing any node:test case.
  // (A malicious test in the same JS isolate remains inherently untrusted.)
  nodeTest.beforeEach(() => {
    sawExecutedTest = true;
  });
  process.on("beforeExit", () => {
    if (!sawExecutedTest && (process.exitCode === undefined || process.exitCode === 0)) {
      failRunner();
    }
  });

  if (payload.entry.endsWith(".cjs")) {
    require(entryUrl);
  } else {
    import(entryUrl).catch(failRunner);
  }
} catch {
  failRunner();
}
