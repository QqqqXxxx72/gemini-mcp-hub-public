// Offline unit tests for client/project-npm.mjs using an injected virtual read(rel, maxBytes).

import assert from "node:assert/strict";
import fs from "node:fs";
import { inspectNpm } from "../client/project-npm.mjs";

const PKG_MAX = 256 * 1024;
const LOCK_MAX = 2 * 1024 * 1024;

function makeReader(files = {}, errors = {}) {
  const calls = [];
  const read = async (rel, maxBytes) => {
    calls.push([rel, maxBytes]);
    if (Object.hasOwn(errors, rel)) {
      throw errors[rel];
    }
    if (!Object.hasOwn(files, rel)) {
      return null;
    }
    return files[rel];
  };
  return { read, calls };
}

function assertOnlyExpectedReads(calls, expectLock = true) {
  assert.equal(calls[0][0], "package.json");
  assert.equal(calls[0][1], PKG_MAX);
  if (expectLock) {
    assert.equal(calls.length, 2);
    assert.equal(calls[1][0], "package-lock.json");
    assert.equal(calls[1][1], LOCK_MAX);
  } else {
    assert.equal(calls.length, 1);
  }
}

function assertOkKeys(res) {
  assert.deepEqual(Object.keys(res).sort(), ["compared", "lock", "scripts", "status"]);
  assert.deepEqual(Object.keys(res.scripts).sort(), ["build", "lint", "test", "typecheck"]);
  for (const k of ["build", "lint", "test", "typecheck"]) {
    assert.equal(typeof res.scripts[k], "boolean");
  }
  assert.equal(typeof res.compared, "boolean");
  assert.equal(res.compared, res.lock === "match" || res.lock === "mismatch");
}

function assertShortKeys(res, status) {
  assert.deepEqual(res, { status });
}

async function runTests() {
  // 1) Missing package.json -> absent (must not read lockfile)
  {
    const { read, calls } = makeReader({});
    const res = await inspectNpm(read);
    assertShortKeys(res, "absent");
    assertOnlyExpectedReads(calls, false);
  }

  // 2) package.json read error / oversized / invalid return -> unavailable, no error leak
  {
    const secret = "SYNTH_ERR_SECRET_111";
    const { read, calls } = makeReader({}, { "package.json": new Error(`boom ${secret}`) });
    const res = await inspectNpm(read);
    assertShortKeys(res, "unavailable");
    assert.ok(!JSON.stringify(res).includes(secret));
    assertOnlyExpectedReads(calls, false);

    const badRet = makeReader({ "package.json": 12345 });
    assertShortKeys(await inspectNpm(badRet.read), "unavailable");
    assertOnlyExpectedReads(badRet.calls, false);
  }

  // 3) Invalid package.json structures (syntax, empty, double BOM, non-object root, bad scripts)
  for (const raw of [
    "",
    "{bad json",
    "\uFEFF\uFEFF{}",
    "[]",
    "null",
    '"str"',
    "42",
    '{"scripts":"echo hi"}',
    '{"scripts":[]}',
    '{"scripts":null}',
  ]) {
    const { read, calls } = makeReader({ "package.json": raw });
    const res = await inspectNpm(read);
    assertShortKeys(res, "invalid");
    assertOnlyExpectedReads(calls, false);
  }

  // 4) Valid BOM package.json + BOM v3 lockfile, scripts booleans, extra scripts & secrets never leaked
  {
    const secret = "SYNTH_SCRIPT_TOKEN_999";
    const pkg = `\uFEFF${JSON.stringify({
      name: `app-${secret}`,
      scripts: {
        build: `node build.mjs --token=${secret}`,
        test: "   ",
        lint: "",
        typecheck: 123,
        deploy: `echo ${secret}`,
      },
      dependencies: { b: "^2.0.0", a: "^1.0.0" },
      devDependencies: { vitest: "1.0.0" },
    })}`;
    const lock = `\uFEFF${JSON.stringify({
      lockfileVersion: 3,
      packages: {
        "": {
          dependencies: { a: "^1.0.0", b: "^2.0.0" },
          devDependencies: { vitest: "1.0.0" },
          optionalDependencies: {},
          peerDependencies: {},
        },
      },
    })}`;
    const { read, calls } = makeReader({ "package.json": pkg, "package-lock.json": lock });
    const res = await inspectNpm(read);
    assertOkKeys(res);
    assert.deepEqual(res, {
      status: "ok",
      scripts: { build: true, test: false, lint: false, typecheck: false },
      lock: "match",
      compared: true,
    });
    assert.ok(!JSON.stringify(res).includes(secret));
    assertOnlyExpectedReads(calls, true);
  }

  // 5) Missing scripts field & absent lockfile
  {
    const { read, calls } = makeReader({ "package.json": '{"name":"minimal"}' });
    const res = await inspectNpm(read);
    assertOkKeys(res);
    assert.deepEqual(res, {
      status: "ok",
      scripts: { build: false, test: false, lint: false, typecheck: false },
      lock: "absent",
      compared: false,
    });
    assertOnlyExpectedReads(calls, true);
  }

  // 6) Non-string / boolean script values stay false; valid test/lint/typecheck detected
  {
    const pkg = JSON.stringify({
      scripts: { build: true, test: "node t", lint: "eslint .", typecheck: "tsc --noEmit" },
    });
    const { read } = makeReader({ "package.json": pkg });
    const res = await inspectNpm(read);
    assertOkKeys(res);
    assert.deepEqual(res.scripts, { build: false, test: true, lint: true, typecheck: true });
  }

  // 7) Lock read error -> unavailable (no secret leak)
  {
    const secret = "SYNTH_LOCK_ERR_222";
    const { read, calls } = makeReader(
      { "package.json": "{}" },
      { "package-lock.json": new Error(`oversized ${secret}`) }
    );
    const res = await inspectNpm(read);
    assertOkKeys(res);
    assert.equal(res.lock, "unavailable");
    assert.equal(res.compared, false);
    assert.ok(!JSON.stringify(res).includes(secret));
    assertOnlyExpectedReads(calls, true);

    const badLockRet = makeReader({ "package.json": "{}", "package-lock.json": {} });
    const r2 = await inspectNpm(badLockRet.read);
    assert.equal(r2.lock, "unavailable");
    assert.equal(r2.compared, false);
  }

  // 8) Lockfile version support: v1 & v4 unsupported; v2 match (all 4 groups, order-independent)
  {
    for (const ver of [1, 4]) {
      const { read } = makeReader({
        "package.json": "{}",
        "package-lock.json": JSON.stringify({ lockfileVersion: ver, packages: { "": {} } }),
      });
      const res = await inspectNpm(read);
      assertOkKeys(res);
      assert.equal(res.lock, "unsupported");
      assert.equal(res.compared, false);
    }

    const pkg = JSON.stringify({
      dependencies: { z: "1.0.0", a: "2.0.0" },
      devDependencies: { d2: "0.2.0", d1: "0.1.0" },
      optionalDependencies: { opt: "3.0.0" },
      peerDependencies: { peer: ">=1" },
    });
    const lockV2 = JSON.stringify({
      lockfileVersion: 2,
      packages: {
        "": {
          peerDependencies: { peer: ">=1" },
          optionalDependencies: { opt: "3.0.0" },
          devDependencies: { d1: "0.1.0", d2: "0.2.0" },
          dependencies: { a: "2.0.0", z: "1.0.0" },
        },
        "node_modules/a": { version: "2.0.0" },
      },
    });
    const { read } = makeReader({ "package.json": pkg, "package-lock.json": lockV2 });
    const res = await inspectNpm(read);
    assertOkKeys(res);
    assert.equal(res.lock, "match");
    assert.equal(res.compared, true);
  }

  // 9) Lockfile mismatch cases (value, extra, missing, moved between groups, optional/peer)
  const mismatchCases = [
    [
      { dependencies: { a: "1.0.0" } },
      { dependencies: { a: "2.0.0" } },
    ],
    [
      { dependencies: { a: "1.0.0" } },
      { dependencies: { a: "1.0.0", b: "1.0.0" } },
    ],
    [
      { dependencies: { a: "1.0.0", b: "1.0.0" } },
      { dependencies: { a: "1.0.0" } },
    ],
    [
      { dependencies: { a: "1.0.0" } },
      { devDependencies: { a: "1.0.0" } },
    ],
    [
      { optionalDependencies: { opt: "1.0.0" } },
      { optionalDependencies: { opt: "1.0.1" } },
    ],
    [
      { peerDependencies: { peer: ">=1" } },
      {},
    ],
  ];
  for (const [m, l] of mismatchCases) {
    const { read } = makeReader({
      "package.json": JSON.stringify(m),
      "package-lock.json": JSON.stringify({ lockfileVersion: 3, packages: { "": l } }),
    });
    const res = await inspectNpm(read);
    assertOkKeys(res);
    assert.equal(res.lock, "mismatch");
    assert.equal(res.compared, true);
  }

  // 10) Invalid lock structures & invalid manifest dep groups
  for (const badLock of [
    "",
    "{bad",
    "\uFEFF\uFEFF{}",
    "[]",
    "null",
    JSON.stringify({}),
    JSON.stringify({ lockfileVersion: "3", packages: { "": {} } }),
    JSON.stringify({ lockfileVersion: 3 }),
    JSON.stringify({ lockfileVersion: 3, packages: [] }),
    JSON.stringify({ lockfileVersion: 3, packages: {} }),
    JSON.stringify({ lockfileVersion: 3, packages: { "": null } }),
    JSON.stringify({ lockfileVersion: 3, packages: { "": { dependencies: "bad" } } }),
    JSON.stringify({ lockfileVersion: 3, packages: { "": { devDependencies: { x: 123 } } } }),
    JSON.stringify({ lockfileVersion: 0, packages: { "": {} } }),
  ]) {
    const { read } = makeReader({ "package.json": "{}", "package-lock.json": badLock });
    const res = await inspectNpm(read);
    assertOkKeys(res);
    assert.equal(res.lock, "invalid");
    assert.equal(res.compared, false);
  }
  // Invalid manifest dep groups must fail immediately as { status: "invalid" } with zero lockfile reads,
  // regardless of whether package-lock.json is absent, valid v3, or fails to read.
  const validLockV3 = JSON.stringify({ lockfileVersion: 3, packages: { "": {} } });
  for (const badPkgDeps of [
    { dependencies: 42 },
    { dependencies: "bad" },
    { devDependencies: { x: 123 } },
    { optionalDependencies: [] },
    { peerDependencies: null },
  ]) {
    const rawPkg = JSON.stringify(badPkgDeps);
    for (const [files, errors] of [
      [{ "package.json": rawPkg }, {}],
      [{ "package.json": rawPkg, "package-lock.json": validLockV3 }, {}],
      [{ "package.json": rawPkg }, { "package-lock.json": new Error("must not read lock") }],
    ]) {
      const { read, calls } = makeReader(files, errors);
      const res = await inspectNpm(read);
      assertShortKeys(res, "invalid");
      assertOnlyExpectedReads(calls, false);
    }
  }

  // 11) Prototype keys safety (no pollution, no prototype chain leak, strict own keys)
  {
    const protoPkg = '{"__proto__":{"scripts":{"build":"echo p"},"dependencies":{"a":"1"}}}';
    const protoLock = '{"__proto__":{"lockfileVersion":3,"packages":{"":{}}}}';
    const r1 = await inspectNpm(makeReader({ "package.json": protoPkg, "package-lock.json": protoLock }).read);
    assert.deepEqual(r1, {
      status: "ok",
      scripts: { build: false, test: false, lint: false, typecheck: false },
      lock: "invalid",
      compared: false,
    });
    assert.equal(({}).scripts, undefined);
    assert.equal(({}).lockfileVersion, undefined);

    const protoScripts = '{"scripts":{"__proto__":{"build":"echo p"},"toString":"echo ts"}}';
    const r2 = await inspectNpm(makeReader({ "package.json": protoScripts }).read);
    assert.deepEqual(r2.scripts, { build: false, test: false, lint: false, typecheck: false });

    const protoPkgDeps = '{"dependencies":{"__proto__":"1.0.0","constructor":"2.0.0"}}';
    const protoLockSame = '{"lockfileVersion":3,"packages":{"":{"dependencies":{"constructor":"2.0.0","__proto__":"1.0.0"}}}}';
    const protoLockEmpty = '{"lockfileVersion":3,"packages":{"":{"dependencies":{}}}}';
    const protoLockObj = '{"lockfileVersion":3,"packages":{"":{"dependencies":{"__proto__":{"a":"1"}}}}}';
    assert.equal((await inspectNpm(makeReader({ "package.json": protoPkgDeps, "package-lock.json": protoLockSame }).read)).lock, "match");
    assert.equal((await inspectNpm(makeReader({ "package.json": protoPkgDeps, "package-lock.json": protoLockEmpty }).read)).lock, "mismatch");
    assert.equal((await inspectNpm(makeReader({ "package.json": "{}", "package-lock.json": protoLockObj }).read)).lock, "invalid");
    assert.equal(Object.prototype.a, undefined);

    const protoPackages = '{"lockfileVersion":3,"packages":{"__proto__":{"dependencies":{}}}}';
    assert.equal((await inspectNpm(makeReader({ "package.json": "{}", "package-lock.json": protoPackages }).read)).lock, "invalid");
  }

  // 12) Sensitive key/value never leaked even on mismatch or invalid
  {
    const secret = "SYNTH_DEP_SECRET_777";
    const { read } = makeReader({
      "package.json": JSON.stringify({ dependencies: { [`pkg-${secret}`]: `git+https://tok:${secret}@example.invalid/r.git` } }),
      "package-lock.json": JSON.stringify({ lockfileVersion: 3, packages: { "": {} } }),
    });
    const res = await inspectNpm(read);
    assert.equal(res.lock, "mismatch");
    assert.ok(!JSON.stringify(res).includes(secret));
  }

  // 13) Missing/invalid read function fails closed as unavailable
  assertShortKeys(await inspectNpm(null), "unavailable");

  // 14) Standalone purity check: client/project-npm.mjs must not import other modules
  const src = fs.readFileSync(new URL("../client/project-npm.mjs", import.meta.url), "utf8");
  assert.ok(!/\bimport\b|\brequire\s*\(/.test(src), "client/project-npm.mjs must have zero imports/requires");

  console.log("=== ALL PROJECT NPM INSPECT TESTS PASSED ===");
}

await runTests();
