// Standalone offline unit tests for client/project-git.mjs (virtual read only).
// Runs directly via: node test/project-git.test.mjs
// Never touches any real .git directory or spawns git.

import assert from "node:assert/strict";
import { inspectGit } from "../client/project-git.mjs";

const SHA1_LOWER = "0123456789abcdef0123456789abcdef01234567";
const SHA1_UPPER = "ABCDEF0123456789ABCDEF0123456789ABCDEF01";
const SHA1_MIXED = "AbCdEf0123456789abcdef0123456789ABCDEF02";
const SHA1_ZERO = "0".repeat(40);
const SHA256_LOWER = "0123456789abcdef".repeat(4);
const SHA256_ZERO = "0".repeat(64);

function createVirtualReader(files = {}, { errors = {}, maxBytesOverrides = {} } = {}) {
  const calls = [];
  const read = async (relative, maxBytes) => {
    calls.push({ relative, maxBytes });
    if (Object.prototype.hasOwnProperty.call(errors, relative)) {
      throw errors[relative];
    }
    if (!Object.prototype.hasOwnProperty.call(files, relative)) {
      return null;
    }
    const content = files[relative];
    if (typeof content === "string") {
      const limit = maxBytesOverrides[relative] ?? maxBytes;
      if (Buffer.byteLength(content, "utf8") > limit) {
        throw new Error("FILE_TOO_LARGE");
      }
    }
    return content;
  };
  return { read, calls };
}

async function run() {
  let passed = 0;
  async function check(name, fn) {
    await fn();
    passed++;
    console.log("PASS " + name);
  }

  await check("absent HEAD returns {status:'absent'} and reads only HEAD", async () => {
    const vr = createVirtualReader({});
    const res = await inspectGit(vr.read);
    assert.deepEqual(res, { status: "absent" });
    assert.deepEqual(vr.calls, [{ relative: ".git/HEAD", maxBytes: 1024 }]);
  });

  await check("detached SHA-1 (LF, CRLF, uppercase, mixed) returns lowercase head", async () => {
    for (const [raw, expected] of [
      [SHA1_LOWER + "\n", SHA1_LOWER],
      [SHA1_UPPER + "\r\n", SHA1_UPPER.toLowerCase()],
      [SHA1_MIXED, SHA1_MIXED.toLowerCase()],
      [SHA256_LOWER + "\n", SHA256_LOWER],
    ]) {
      const vr = createVirtualReader({ ".git/HEAD": raw });
      const res = await inspectGit(vr.read);
      assert.deepEqual(res, { status: "detached", branch: null, head: expected });
      assert.deepEqual(vr.calls, [{ relative: ".git/HEAD", maxBytes: 1024 }]);
    }
  });

  await check("all-zero SHA-1/SHA-256 and wrong-length hashes are unsupported", async () => {
    for (const raw of [SHA1_ZERO + "\n", SHA256_ZERO + "\n", "a".repeat(39) + "\n", "a".repeat(41) + "\n", "a".repeat(63) + "\n", "g".repeat(40) + "\n"]) {
      const vr = createVirtualReader({ ".git/HEAD": raw });
      assert.deepEqual(await inspectGit(vr.read), { status: "unsupported" });
      assert.equal(vr.calls.length, 1);
    }
  });

  await check("attached simple and slash branch prefers loose ref and skips packed-refs", async () => {
    const branch = "feature/Team-1/v1.2_rc.3";
    const vr = createVirtualReader({
      ".git/HEAD": `ref: refs/heads/${branch}\n`,
      [`.git/refs/heads/${branch}`]: SHA1_UPPER + "\n",
      ".git/packed-refs": `${SHA1_LOWER} refs/heads/${branch}\n`,
    });
    const res = await inspectGit(vr.read);
    assert.deepEqual(res, { status: "attached", branch, head: SHA1_UPPER.toLowerCase() });
    assert.deepEqual(vr.calls, [
      { relative: ".git/HEAD", maxBytes: 1024 },
      { relative: `.git/refs/heads/${branch}`, maxBytes: 1024 },
    ]);
  });

  await check("attached SHA-256 loose ref succeeds", async () => {
    const vr = createVirtualReader({
      ".git/HEAD": "ref: refs/heads/main\r\n",
      ".git/refs/heads/main": SHA256_LOWER + "\r\n",
    });
    assert.deepEqual(await inspectGit(vr.read), { status: "attached", branch: "main", head: SHA256_LOWER });
  });

  await check("malformed or all-zero loose ref returns unsupported without falling back to packed-refs", async () => {
    for (const badRef of [SHA1_ZERO + "\n", "ref: refs/heads/other\n", "corrupt\n", "\uFEFF" + SHA1_LOWER + "\n", SHA1_LOWER + "\nextra\n", ""]) {
      const vr = createVirtualReader({
        ".git/HEAD": "ref: refs/heads/main\n",
        ".git/refs/heads/main": badRef,
        ".git/packed-refs": `${SHA1_LOWER} refs/heads/main\n`,
      });
      assert.deepEqual(await inspectGit(vr.read), { status: "unsupported" });
      assert.deepEqual(vr.calls.map((c) => c.relative), [".git/HEAD", ".git/refs/heads/main"]);
    }
  });

  await check("missing loose ref falls back to packed-refs exact unique match with comments and peeled lines", async () => {
    const packed = [
      "# pack-refs with: peeled fully-peeled sorted ",
      `${SHA1_MIXED} refs/heads/feature/Alpha`,
      `${SHA1_LOWER} refs/tags/v1.0`,
      `^${SHA1_UPPER}`,
      "",
    ].join("\n");
    const vr = createVirtualReader({
      ".git/HEAD": "ref: refs/heads/feature/Alpha\n",
      ".git/packed-refs": packed,
    });
    assert.deepEqual(await inspectGit(vr.read), {
      status: "attached",
      branch: "feature/Alpha",
      head: SHA1_MIXED.toLowerCase(),
    });
    assert.deepEqual(vr.calls, [
      { relative: ".git/HEAD", maxBytes: 1024 },
      { relative: ".git/refs/heads/feature/Alpha", maxBytes: 1024 },
      { relative: ".git/packed-refs", maxBytes: 1024 * 1024 },
    ]);
  });

  await check("packed-refs match is case-sensitive and reports unresolved when missing", async () => {
    const vr = createVirtualReader({
      ".git/HEAD": "ref: refs/heads/Main\n",
      ".git/packed-refs": `${SHA1_LOWER} refs/heads/main\n`,
    });
    assert.deepEqual(await inspectGit(vr.read), { status: "unresolved", branch: "Main", head: null });

    const vrNoPacked = createVirtualReader({ ".git/HEAD": "ref: refs/heads/dev\n" });
    assert.deepEqual(await inspectGit(vrNoPacked.read), { status: "unresolved", branch: "dev", head: null });
  });

  await check("packed-refs duplicate matching target, malformed line, BOM, orphan peeled line, or zero hash returns unsupported", async () => {
    for (const packed of [
      `${SHA1_LOWER} refs/heads/main\n${SHA1_UPPER} refs/heads/main\n`,
      "not-a-valid-line\n",
      `\uFEFF${SHA1_LOWER} refs/heads/main\n`,
      `^${SHA1_LOWER}\n`,
      `${SHA1_ZERO} refs/heads/main\n`,
      `${SHA256_LOWER} refs/tags/v1\n^${SHA1_LOWER}\n`,
      `${SHA1_LOWER} refs/heads/main\n${SHA256_LOWER} refs/heads/other\n`,
      `${SHA256_LOWER} refs/heads/other\n${SHA1_LOWER} refs/heads/main\n`,
      `${SHA1_LOWER} refs/heads/main\rgarbage\n`,
    ]) {
      const vr = createVirtualReader({
        ".git/HEAD": "ref: refs/heads/main\n",
        ".git/packed-refs": packed,
      });
      assert.deepEqual(await inspectGit(vr.read), { status: "unsupported" });
    }
  });

  await check("invalid HEAD formats and non-heads symbolic refs return unsupported without reading further", async () => {
    for (const head of [
      "",
      "   \n",
      "\uFEFF" + SHA1_LOWER + "\n",
      "ref: refs/tags/v1.0\n",
      "ref: refs/remotes/origin/main\n",
      "ref:refs/heads/main\n",
      "ref:  refs/heads/main\n",
      "ref: refs/heads/main\nmore\n",
      "ref: refs/heads/main extra\n",
      "gitdir: ../other/.git\n",
      "symbolic: refs/heads/main\n",
      `${SHA1_LOWER}\n${SHA1_UPPER}\n`,
    ]) {
      const vr = createVirtualReader({ ".git/HEAD": head });
      assert.deepEqual(await inspectGit(vr.read), { status: "unsupported" });
      assert.deepEqual(vr.calls, [{ relative: ".git/HEAD", maxBytes: 1024 }]);
    }
  });

  await check("dangerous branch names (dot segments, lock, device, control, ADS, depth, len, sensitive, secret) never reach read()", async () => {
    const badBranches = [
      "",
      "/main",
      "main/",
      "a//b",
      "../secret",
      "a/../b",
      ".hidden/main",
      "a/.env",
      "a/b.",
      "a/b.lock",
      "a\\b",
      "a:stream",
      "a b",
      "a~1",
      "a^1",
      "a?b",
      "a*b",
      "a[0]",
      "a@{0}",
      "a\x00b",
      "a\x1fb",
      "CON",
      "feature/nul",
      "feature/COM1.txt",
      "feature/lpt9",
      "feature/id_rsa",
      "feature/credentials",
      "feature/cert.pem",
      "feature/priv.key",
      "feature/servers.json",
      "feature/servers.json/sub",
      "feature/demo.keystore",
      "feature/demo.keystore/sub",
      "feature/gmcp_at_" + "A".repeat(17),
      "feature/sub/gmcp_at_" + "A".repeat(17) + "/end",
      "ghp_1234567890abcdef",
      "sk-1234567890",
      "a/b/c/d/e/f/g/h/i", // depth 9 > 8
      "a".repeat(65),      // segment > 64
      "a".repeat(50) + "/" + "b".repeat(50) + "/" + "c".repeat(30), // total > 128
      "中文分支",
    ];
    for (const br of badBranches) {
      const vr = createVirtualReader({ ".git/HEAD": `ref: refs/heads/${br}\n` });
      const res = await inspectGit(vr.read);
      assert.deepEqual(res, { status: "unsupported" }, `Expected unsupported for branch ${JSON.stringify(br)}`);
      assert.ok(!("branch" in res) && !JSON.stringify(res).includes(br.slice(0, 12) || "___"), `Branch leaked for ${JSON.stringify(br)}`);
      assert.deepEqual(vr.calls, [{ relative: ".git/HEAD", maxBytes: 1024 }], `Branch ${JSON.stringify(br)} must not be passed to read()`);
    }
  });

  await check("read exceptions, oversize truncation, non-string return, and invalid reader return {status:'unavailable'} without leaking error text", async () => {
    const secretErr = new Error("SENSITIVE_PATH_OR_SECRET_XYZ");
    for (const [label, opts] of [
      ["HEAD throws", { files: {}, errors: { ".git/HEAD": secretErr } }],
      ["HEAD oversize", { files: { ".git/HEAD": "a".repeat(1025) } }],
      ["HEAD non-string", { files: { ".git/HEAD": { bad: true } } }],
      ["loose throws", { files: { ".git/HEAD": "ref: refs/heads/main\n" }, errors: { ".git/refs/heads/main": secretErr } }],
      ["loose oversize", { files: { ".git/HEAD": "ref: refs/heads/main\n", ".git/refs/heads/main": "a".repeat(1025) } }],
      ["packed throws", { files: { ".git/HEAD": "ref: refs/heads/main\n" }, errors: { ".git/packed-refs": secretErr } }],
      ["packed oversize", { files: { ".git/HEAD": "ref: refs/heads/main\n", ".git/packed-refs": "# " + "a".repeat(1024 * 1024) } }],
    ]) {
      const vr = createVirtualReader(opts.files, { errors: opts.errors });
      const res = await inspectGit(vr.read);
      assert.deepEqual(res, { status: "unavailable" }, label);
      assert.ok(!JSON.stringify(res).includes("SENSITIVE"), label);
    }

    assert.deepEqual(await inspectGit(null), { status: "unavailable" });
    assert.deepEqual(await inspectGit(undefined), { status: "unavailable" });
  });

  console.log("SUMMARY: passed=" + passed);
}

run().catch((err) => {
  console.error("FAIL:", err && err.stack ? err.stack : err);
  process.exit(1);
});
