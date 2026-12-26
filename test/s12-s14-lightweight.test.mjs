// S12-S14 Lightweight tool-surface, conditional-read, compact-output, and traceable edit/verify regression tests.
// Strictly offline & isolated in os.tmpdir().

import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { computeFileHandleSha256 } from "../client/file-tx.mjs";
import { executeTool, stopToolsSubsystem } from "../client/tools.mjs";
import { builtinSchemas, DEFAULT_TOOLS_SCHEMA, COMPACT_TOOLS_SCHEMA, TOOLS_SCHEMA } from "../shared/protocol.mjs";
import { compactResultForJsonCap, retainLogText } from "../worker/relay-retention.mjs";
import { capApprovalResultJson } from "../worker/relay-audit.mjs";

async function withTempWs(fn) {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "gmh-s12-s14-"));
  const ws = path.join(tmpDir, "ws");
  const chk = path.join(tmpDir, "chk");
  await fs.mkdir(ws, { recursive: true });
  await fs.mkdir(chk, { recursive: true });
  const state = {
    mode: "auto",
    workspaces: [{ path: ws, enabled: true }],
    checkpointsDir: chk,
  };
  try {
    return await fn({ tmpDir, ws, chk, state });
  } finally {
    stopToolsSubsystem();
    await fs.rm(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 }).catch(() => {});
  }
}

async function testS12SchemasAndParity() {
  const def = builtinSchemas("default");
  const cmp = builtinSchemas("compact");
  const compat = builtinSchemas("compat");
  assert.equal(def, DEFAULT_TOOLS_SCHEMA);
  assert.equal(cmp, COMPACT_TOOLS_SCHEMA);
  assert.equal(compat, TOOLS_SCHEMA);
  assert.equal(def.length, 14);
  assert.equal(cmp.length, 12);
  assert.equal(compat.length, 19);

  const defBytes = Buffer.byteLength(JSON.stringify(def), "utf-8");
  assert.ok(defBytes <= 10240, `Expected default schema <= 10240 B, got ${defBytes} B`);

  const defNames = new Set(def.map((t) => t.name));
  for (const alias of ["grep_search", "find_files", "project_tree", "list_dir", "edit_file"]) {
    assert.ok(!defNames.has(alias), `${alias} must be hidden from default`);
    assert.ok(compat.some((t) => t.name === alias), `${alias} must remain in compat`);
  }
  const searchBatch = def.find((t) => t.name === "search_batch");
  assert.deepEqual(searchBatch.inputSchema.properties.queries.items.properties.type.enum, ["grep", "find", "tree", "list"]);

  await withTempWs(async ({ tmpDir, ws, state }) => {
    await fs.mkdir(path.join(ws, "node_modules", "pkg"), { recursive: true });
    await fs.mkdir(path.join(ws, "empty_dir"), { recursive: true });
    await fs.writeFile(path.join(ws, "hello.txt"), "hello world\n", "utf-8");
    await fs.writeFile(path.join(ws, ".env"), "SECRET=123\n", "utf-8");
    await fs.writeFile(path.join(ws, "servers.json.bak"), "{}\n", "utf-8");
    await fs.writeFile(path.join(ws, "node_modules", "pkg", "index.js"), "module.exports=1;\n", "utf-8");

    // 1. list_dir vs search_batch(type:'list') shared enumeration & filtering semantics
    const directRoot = await executeTool("list_dir", { path: "." }, state);
    const batchRoot = await executeTool("search_batch", { queries: [{ type: "list", path: "." }] }, state);
    assert.equal(directRoot.ok, true);
    assert.equal(batchRoot.ok, true);
    assert.ok(directRoot.text.includes("<DIR>  node_modules"), "list_dir must include node_modules");
    assert.ok(!directRoot.text.includes(".env") && !directRoot.text.includes("servers.json.bak"), "list_dir must filter sensitive files");
    assert.ok(batchRoot.text.includes(directRoot.text));

    const treeRoot = await executeTool("search_batch", { queries: [{ type: "tree", path: "." }] }, state);
    assert.ok(!treeRoot.text.includes("node_modules"), "tree skips node_modules whereas list retains it");

    const directEmpty = await executeTool("list_dir", { path: "empty_dir" }, state);
    const batchEmpty = await executeTool("search_batch", { queries: [{ type: "list", path: "empty_dir" }] }, state);
    assert.ok(directEmpty.text.includes("(empty)"));
    assert.ok(batchEmpty.text.includes(directEmpty.text));

    const directFile = await executeTool("list_dir", { path: "hello.txt" }, state);
    const batchFile = await executeTool("search_batch", { queries: [{ type: "list", path: "hello.txt" }] }, state);
    assert.match(directFile.text, /\(12 bytes\)/);
    assert.ok(batchFile.text.includes(directFile.text));

    // Sensitive symlink hidden & broken / outside symlink handled without throwing or reading outside target
    const outsideDir = path.join(tmpDir, "outside");
    await fs.mkdir(outsideDir, { recursive: true });
    await fs.writeFile(path.join(outsideDir, "secret.txt"), "OUTSIDE_SECRET_BODY\n", "utf-8");
    try {
      await fs.symlink(path.join(ws, ".env"), path.join(ws, "env_link.txt"));
      await fs.symlink(path.join(ws, "does_not_exist_target"), path.join(ws, "broken_link.txt"));
      await fs.symlink(outsideDir, path.join(ws, "outside_junc"), process.platform === "win32" ? "junction" : "dir");
      const dLink = await executeTool("list_dir", { path: "." }, state);
      const bLink = await executeTool("search_batch", { queries: [{ type: "list", path: "." }] }, state);
      assert.equal(dLink.ok, true);
      assert.equal(bLink.ok, true);
      assert.ok(!dLink.text.includes("env_link.txt"));
      assert.ok(!bLink.text.includes("env_link.txt"));
      assert.ok(!dLink.text.includes("OUTSIDE_SECRET_BODY"));
      assert.ok(!bLink.text.includes("OUTSIDE_SECRET_BODY"));
      const escapeList = await executeTool("search_batch", { queries: [{ type: "list", path: "outside_junc" }] }, state);
      assert.ok(escapeList.text.includes("[ERROR]"));
    } catch {
      // Symlink creation may require privilege on some Windows setups
    }

    // 2. read_file vs read_files_batch preserved semantic differences
    const rf = await executeTool("read_file", { path: "hello.txt" }, state);
    assert.equal(rf.ok, true);
    assert.ok(Array.isArray(rf.content) && rf.content.length === 2);
    assert.match(rf.content[1].text, /\[file_meta\] sha256:[0-9a-f]{16} bytes:12 read_tag:full:[0-9a-f]{16}/);

    const rfb = await executeTool("read_files_batch", { files: [{ path: "hello.txt" }, { path: "missing.txt" }] }, state);
    assert.equal(rfb.ok, true);
    assert.ok(rfb.text.includes("hello world"));
    assert.ok(rfb.text.includes("[ERROR]"), "read_files_batch preserves per-item error isolation");

    // 3. edit_file direct call compatibility & edit_files_batch single-file parity
    const ef = await executeTool("edit_file", {
      path: "hello.txt",
      expected_sha256: rf.meta.sha256Short,
      target: "hello",
      replacement: "hi",
    }, state);
    assert.equal(ef.ok, true);
    const rf2 = await executeTool("read_file", { path: "hello.txt" }, state);
    const eb = await executeTool("edit_files_batch", {
      files: [{ path: "hello.txt", expected_sha256: rf2.meta.sha256Short, target: "hi", replacement: "hey" }],
    }, state);
    assert.equal(eb.ok, true);
    assert.equal(await fs.readFile(path.join(ws, "hello.txt"), "utf-8"), "hey world\n");
  });

  console.log(`[PASS] S12 schemas (default=${def.length}/${defBytes}B, compact=${cmp.length}, compat=${compat.length}) & entry parity`);
}

async function testS13ConditionalReadAndCompactOutput() {
  await withTempWs(async ({ ws, state }) => {
    const longContent = Array.from({ length: 40 }, (_, i) => `line_${i + 1}: value=${i * 10} MARKER_HIT`).join("\n") + "\n";
    await fs.mkdir(path.join(ws, "nested", "deep"), { recursive: true });
    const f1 = path.join(ws, "nested", "deep", "alpha.mjs");
    const f2 = path.join(ws, "nested", "deep", "beta.mjs");
    await fs.writeFile(f1, longContent, "utf-8");
    await fs.writeFile(f2, "const x = 1;\n// MARKER_HIT adjacent 1\n// MARKER_HIT adjacent 2\nconst y = 2;\n// MARKER_HIT far\n", "utf-8");
    await fs.writeFile(path.join(ws, "nested", "with_secret.txt"), "line1\nsecret_val=ghp_abcdefghijklmnopqrstuvwxyz1234567890\nline3\n", "utf-8");
    await fs.writeFile(path.join(ws, ".env"), "TOP_SECRET=do_not_read\n", "utf-8");

    // 1. First read without if_sha256 returns full text + separate sha256 & read_tag
    const r1 = await executeTool("read_file", { path: "nested/deep/alpha.mjs" }, state);
    assert.equal(r1.ok, true);
    assert.equal(r1.meta?.unchanged, undefined);
    const hash = r1.meta.sha256Short;
    const fullTag = r1.meta.readToken;
    assert.equal(fullTag, `full:${hash}`);
    assert.ok(r1.content[1].text.includes(`read_tag:full:${hash}`));

    // 2. Bare CAS hash MUST NOT trigger unchanged (prevents P0 truncated/sliced -> full false unchanged!)
    const rBareHash = await executeTool("read_file", { path: "nested/deep/alpha.mjs", if_sha256: hash }, state);
    assert.equal(rBareHash.ok, true);
    assert.equal(rBareHash.meta?.unchanged, undefined, "Bare CAS hash must never trigger unchanged");
    assert.ok(rBareHash.text.includes("line_1:"));

    const rShaPrefix = await executeTool("read_file", { path: "nested/deep/alpha.mjs", if_sha256: `sha256:${r1.meta.sha256}` }, state);
    assert.equal(rShaPrefix.meta?.unchanged, undefined, "sha256: CAS hash must never trigger unchanged");

    // 3. P0 regression: truncated read (max_bytes:20) emits NO read_tag; subsequent full read with its sha256 returns full body
    const rTruncFirst = await executeTool("read_file", { path: "nested/deep/alpha.mjs", max_bytes: 20 }, state);
    assert.equal(rTruncFirst.ok, true);
    assert.equal(rTruncFirst.meta?.readToken, undefined, "Byte-truncated read must not issue a read_tag");
    assert.ok(!rTruncFirst.content[1].text.includes("read_tag:"));
    const rFullAfterTrunc = await executeTool("read_file", { path: "nested/deep/alpha.mjs", if_sha256: rTruncFirst.meta.sha256Short }, state);
    assert.equal(rFullAfterTrunc.meta?.unchanged, undefined);
    assert.ok(rFullAfterTrunc.text.includes("line_40:"));

    // 4. P0 regression: sliced read (L1-2) emits ONLY L1-2 read_tag; subsequent full read MUST NOT return unchanged
    const rSlice12 = await executeTool("read_file", { path: "nested/deep/alpha.mjs", start_line: 1, end_line: 2 }, state);
    assert.equal(rSlice12.meta?.readToken, `L1-2:${hash}`);
    assert.ok(rSlice12.content[1].text.includes(`read_tag:L1-2:${hash}`));
    const rFullWithSliceTok = await executeTool("read_file", { path: "nested/deep/alpha.mjs", if_sha256: rSlice12.meta.readToken }, state);
    assert.equal(rFullWithSliceTok.meta?.unchanged, undefined, "Slice read_tag must never skip a full-file read");
    assert.ok(rFullWithSliceTok.text.includes("line_40:"));

    // 5. Conditional full-file read with explicit full:<hex> or read_tag:full:<hex> hits UNCHANGED
    const rUnchanged1 = await executeTool("read_file", { path: "nested/deep/alpha.mjs", if_sha256: fullTag }, state);
    assert.equal(rUnchanged1.ok, true);
    assert.equal(rUnchanged1.meta?.unchanged, true);
    assert.match(rUnchanged1.text, /^\[UNCHANGED\] read_tag:full:[0-9a-f]{16} bytes:\d+$/);
    assert.ok(Buffer.byteLength(rUnchanged1.text) < Buffer.byteLength(r1.text) * 0.2);

    const rUnchanged2 = await executeTool("read_file", { path: "nested/deep/alpha.mjs", if_sha256: `read_tag:full:${r1.meta.sha256}` }, state);
    assert.equal(rUnchanged2.meta?.unchanged, true);

    // 6. P1-1 end-to-end batch round-trip strictly from visible MCP text (NOT internal meta!) + secret redaction preserved
    const firstBatch = await executeTool("read_files_batch", {
      files: [
        { path: "nested/deep/alpha.mjs" },
        { path: "nested/deep/beta.mjs", start_line: 1, end_line: 3 },
        { path: "nested/with_secret.txt" },
      ],
    }, state);
    assert.equal(firstBatch.ok, true);
    assert.ok(!firstBatch.text.includes("ghp_abcdefghijklmnopqrstuvwxyz1234567890"), "Body secret must still be redacted in batch");
    assert.ok(firstBatch.text.includes("[REDACTED]"), "Redaction placeholder expected for body secret");
    assert.ok(!firstBatch.text.includes("read_tag:[REDACTED]"), "read_tag must NEVER be self-redacted");
    const extractedTags = [...firstBatch.text.matchAll(/read_tag:((?:full|L\d+-\d+):[0-9a-f]{16})/g)].map((m) => m[1]);
    assert.equal(extractedTags.length, 3, `Expected 3 visible read_tags in batch text, got ${JSON.stringify(extractedTags)}`);
    assert.ok(extractedTags[0].startsWith("full:"));
    assert.ok(extractedTags[1].startsWith("L1-3:"));
    assert.ok(extractedTags[2].startsWith("full:"));

    const secondBatch = await executeTool("read_files_batch", {
      files: [
        { path: "nested/deep/alpha.mjs", if_sha256: extractedTags[0] },
        { path: "nested/deep/beta.mjs", start_line: 1, end_line: 3, if_sha256: extractedTags[1] },
        { path: "nested/with_secret.txt", if_sha256: extractedTags[2] },
      ],
    }, state);
    assert.equal(secondBatch.ok, true);
    const unchangedMatches = [...secondBatch.text.matchAll(/\[UNCHANGED\] read_tag:(?:full|L1-3):[0-9a-f]{16} bytes:\d+/g)];
    assert.equal(unchangedMatches.length, 3, `All 3 batch items must hit UNCHANGED from visible tags:\n${secondBatch.text}`);
    assert.ok(!secondBatch.text.includes("read_tag:[REDACTED]"));

    // Also verify read_tag survives audit redaction when NOT truncated
    const auditedSmall = JSON.parse(capApprovalResultJson({ ok: true, text: firstBatch.text, content: null }));
    assert.ok(auditedSmall.text.includes(`read_tag:${extractedTags[0]}`), "Untruncated audit must preserve read_tag");

    // 7. P1-3 outer lossy truncation (batch_tools 240K via retainLogText & 256KiB capApprovalResultJson) MUST strip all read_tags
    const bigBlockA = `${"A".repeat(170_000)}\n[file_meta] sha256:${hash} bytes:170000 read_tag:full:${hash}`;
    const bigBlockB = `${"B".repeat(170_000)}\n[file_meta] sha256:${hash} bytes:170000 read_tag:full:${hash}`;
    const outerBatchTrunc = retainLogText({
      text: `${bigBlockA}\n\n${bigBlockB}`,
      maxChars: 240000,
      capLabel: "240000 UTF-16 code units batch output cap",
    });
    assert.ok(!/read_tag:(?:full|L\d+-\d+):[0-9a-f]{16,64}/i.test(outerBatchTrunc), "retainLogText lossy truncation must strip all read_tags");
    assert.ok(outerBatchTrunc.includes("[read_tag omitted]"));

    const outerAuditTrunc = compactResultForJsonCap({
      ok: true,
      text: `${bigBlockA}\n\n${bigBlockB}`,
      content: null,
      maxBytes: 262144,
      capLabel: "256KB approval storage cap",
    });
    assert.ok(!/read_tag:(?:full|L\d+-\d+):[0-9a-f]{16,64}/i.test(outerAuditTrunc), "256KiB JSON cap truncation must strip all read_tags");

    // 8. Byte-truncated read with full:<hex> MUST NOT return unchanged
    const rTruncCond = await executeTool("read_file", { path: "nested/deep/alpha.mjs", max_bytes: 50, if_sha256: fullTag }, state);
    assert.equal(rTruncCond.ok, true);
    assert.equal(rTruncCond.meta?.unchanged, undefined);
    assert.ok(rTruncCond.text.includes("truncated at 50"));

    // 9. Sliced read with matching L5-10 tag hits UNCHANGED; mismatched range or full:<hex> returns slice text
    const rSlice = await executeTool("read_file", { path: "nested/deep/alpha.mjs", start_line: 5, end_line: 10 }, state);
    const sliceTag = rSlice.meta.readToken;
    assert.equal(sliceTag, `L5-10:${hash}`);
    const rSliceMatch = await executeTool("read_file", { path: "nested/deep/alpha.mjs", start_line: 5, end_line: 10, if_sha256: sliceTag }, state);
    assert.equal(rSliceMatch.meta?.unchanged, true);
    assert.ok(rSliceMatch.text.includes(`read_tag:${sliceTag}`));

    const rSliceWrongRange = await executeTool("read_file", { path: "nested/deep/alpha.mjs", start_line: 11, end_line: 15, if_sha256: sliceTag }, state);
    assert.equal(rSliceWrongRange.meta?.unchanged, undefined);
    assert.ok(rSliceWrongRange.text.includes("11: line_11:"));

    const rSliceWithFullTag = await executeTool("read_file", { path: "nested/deep/alpha.mjs", start_line: 5, end_line: 10, if_sha256: fullTag }, state);
    assert.equal(rSliceWithFullTag.meta?.unchanged, undefined, "Scope mismatch conservatively returns slice");

    // 10. >64 KiB short-circuit sliced read conditional tag round-trip
    const bigLines = Array.from({ length: 1800 }, (_, i) => `big_line_${i + 1}: ${"x".repeat(40)}`).join("\n") + "\n";
    assert.ok(Buffer.byteLength(bigLines) > 70_000);
    const fBig = path.join(ws, "big_short_circuit.txt");
    await fs.writeFile(fBig, bigLines, "utf-8");
    const rBigSlice1 = await executeTool("read_file", { path: "big_short_circuit.txt", start_line: 1, end_line: 5 }, state);
    assert.equal(rBigSlice1.ok, true);
    assert.ok(rBigSlice1.meta?.readToken?.startsWith("L1-5:"));
    const rBigSlice2 = await executeTool("read_file", { path: "big_short_circuit.txt", start_line: 1, end_line: 5, if_sha256: rBigSlice1.meta.readToken }, state);
    assert.equal(rBigSlice2.meta?.unchanged, true);
    const rBigFullWrong = await executeTool("read_file", { path: "big_short_circuit.txt", if_sha256: rBigSlice1.meta.readToken }, state);
    assert.equal(rBigFullWrong.meta?.unchanged, undefined);

    // 11. >8 MiB file (no sha256) never emits read_tag and never hits unchanged
    const fHuge = path.join(ws, "over_8mb.txt");
    const hugeBuf = Buffer.alloc(8 * 1024 * 1024 + 64, 0x61);
    await fs.writeFile(fHuge, hugeBuf);
    const rHuge = await executeTool("read_file", { path: "over_8mb.txt", start_line: 1, end_line: 1, if_sha256: fullTag }, state);
    assert.equal(rHuge.ok, true);
    assert.equal(rHuge.meta?.sha256, null);
    assert.equal(rHuge.meta?.readToken, undefined);
    assert.equal(rHuge.meta?.unchanged, undefined);

    // 12. computeFileHandleSha256 rejects short-read, concurrent append, AND final stat() exception
    const fakeShortFh = {
      read: async (buf, off, len, pos) => {
        if (pos === 0) { buf.write("abc", off, 3, "utf-8"); return { bytesRead: 3 }; }
        return { bytesRead: 0 };
      },
      stat: async () => ({ size: 10 }),
    };
    assert.equal(await computeFileHandleSha256(fakeShortFh, 10), null, "Short read must return null hash");

    const fakeGrownFh = {
      read: async (buf, off, len, pos) => {
        if (pos === 0) { buf.write("0123456789", off, 10, "utf-8"); return { bytesRead: 10 }; }
        buf.write("X", off, 1, "utf-8");
        return { bytesRead: 1 };
      },
      stat: async () => ({ size: 11 }),
    };
    assert.equal(await computeFileHandleSha256(fakeGrownFh, 10), null, "Concurrent append must return null hash");

    const fakeStatFailFh = {
      read: async (buf, off, len, pos) => {
        if (pos === 0) { buf.write("0123456789", off, 10, "utf-8"); return { bytesRead: 10 }; }
        return { bytesRead: 0 };
      },
      stat: async () => { throw new Error("EIO: stat failed"); },
    };
    assert.equal(await computeFileHandleSha256(fakeStatFailFh, 10), null, "Final stat() error must fail-closed to null");

    // 13. Simulated unexpected EOF in normal read & >64KiB short-circuit slice read (P1-1 old + P2-1)
    const origOpen = fs.open;
    try {
      // 13a. Normal full read short-reads 4 of 70004 bytes -> explicit incomplete-read notice, no sha256/read_tag
      fs.open = async (p, flags) => {
        if (path.resolve(String(p)) === path.resolve(fBig)) {
          let readCalls = 0;
          return {
            stat: async () => ({ isDirectory: () => false, size: 70004 }),
            read: async (buf, off, len, pos) => {
              readCalls++;
              if (readCalls === 1 && pos === 0) {
                buf.write("head", off, 4, "utf-8");
                return { bytesRead: 4 };
              }
              return { bytesRead: 0 };
            },
            close: async () => {},
          };
        }
        return origOpen(p, flags);
      };
      const shortNormal = await executeTool("read_file", { path: "big_short_circuit.txt" }, state);
      assert.equal(shortNormal.ok, true);
      assert.equal(shortNormal.meta?.sha256, null);
      assert.equal(shortNormal.meta?.readToken, undefined);
      assert.equal(shortNormal.meta?.incompleteRead, true);
      assert.ok(shortNormal.text.includes("incomplete read: got 4 of 70004 bytes"));

      // 13b. >64KiB short-circuit slice read hits unexpected EOF then file recovers size -> MUST NOT issue hash/read_tag
      fs.open = async (p, flags) => {
        if (path.resolve(String(p)) === path.resolve(fBig)) {
          let step = 0;
          return {
            stat: async () => ({ isDirectory: () => false, size: 70004 }),
            read: async (buf, off, len, pos) => {
              step++;
              if (step === 1) {
                buf.write("line1\n", off, 6, "utf-8");
                return { bytesRead: 6 };
              }
              if (step === 2) {
                return { bytesRead: 0 }; // unexpected EOF before end line
              }
              // Even if subsequent reads pretend to recover bytes, short-circuit must already have aborted hashing
              const fill = Math.min(len, Math.max(0, 70004 - pos));
              buf.fill(0x61, off, off + fill);
              return { bytesRead: fill };
            },
            close: async () => {},
          };
        }
        return origOpen(p, flags);
      };
      const shortSlice = await executeTool("read_file", { path: "big_short_circuit.txt", start_line: 1, end_line: 50 }, state);
      assert.equal(shortSlice.ok, true);
      assert.equal(shortSlice.meta?.sha256, null, "Unexpected EOF in short-circuit slice must forbid hashing");
      assert.equal(shortSlice.meta?.readToken, undefined, "Unexpected EOF in short-circuit slice must forbid read_tag");
      assert.equal(shortSlice.meta?.incompleteRead, true);
      assert.ok(shortSlice.text.includes("incomplete read: got 6 of 70004 bytes"));
    } finally {
      fs.open = origOpen;
    }

    // 14. Mixed batch truncation: first item hits UNCHANGED, later 5x55KB files trigger 240K cap -> ZERO read_tag anywhere!
    const chunk55k = "Z".repeat(55_000) + "\n";
    for (let i = 1; i <= 5; i++) {
      await fs.writeFile(path.join(ws, `bulk_${i}.txt`), chunk55k, "utf-8");
    }
    const rMixedTrunc = await executeTool("read_files_batch", {
      files: [
        { path: "nested/deep/alpha.mjs", if_sha256: extractedTags[0] },
        ...[1, 2, 3, 4, 5].map((i) => ({ path: `bulk_${i}.txt` })),
      ],
    }, state);
    assert.equal(rMixedTrunc.ok, true);
    assert.ok(rMixedTrunc.text.includes("[UNCHANGED] bytes:"));
    assert.ok(rMixedTrunc.text.includes("batch output truncated at 240000 chars; read_tag omitted"));
    assert.ok(!/read_tag:(?:full|L\d+-\d+):[0-9a-f]{16,64}/i.test(rMixedTrunc.text), "Mixed truncated batch must emit zero read_tags");

    // 15. Content change invalidates read_tag & permissions cannot be bypassed
    await fs.writeFile(f1, longContent + "line_41: changed\n", "utf-8");
    const rChanged = await executeTool("read_file", { path: "nested/deep/alpha.mjs", if_sha256: fullTag }, state);
    assert.equal(rChanged.ok, true);
    assert.equal(rChanged.meta?.unchanged, undefined);
    assert.ok(rChanged.text.includes("line_41: changed"));

    const envRaw = await fs.readFile(path.join(ws, ".env"));
    const envHash = crypto.createHash("sha256").update(envRaw).digest("hex").slice(0, 16);
    await assert.rejects(
      () => executeTool("read_file", { path: ".env", if_sha256: `full:${envHash}` }, state),
      /敏感|拒绝|blocked|sensitive/i
    );
    const disabledState = { ...state, workspaces: [{ path: ws, enabled: false }] };
    await assert.rejects(
      () => executeTool("read_file", { path: "nested/deep/beta.mjs", if_sha256: fullTag }, disabledState),
      /工作区|workspace|拒绝/i
    );

    // 16. search_batch(type:'grep') grouping, single-file & CROSS-FILE exact/over-limit truncation & redaction
    const directGrep = await executeTool("grep_search", { path: "nested", pattern: "MARKER_HIT" }, state);
    const compactGrep = await executeTool("search_batch", { queries: [{ type: "grep", path: "nested", pattern: "MARKER_HIT", max_results: 100 }] }, state);
    assert.equal(directGrep.ok, true);
    assert.equal(compactGrep.ok, true);
    assert.ok(compactGrep.text.includes("deep/beta.mjs"));
    assert.ok(compactGrep.text.includes("  2: // MARKER_HIT adjacent 1\n  3: // MARKER_HIT adjacent 2\n  --\n  5: // MARKER_HIT far"));
    assert.ok(Buffer.byteLength(compactGrep.text, "utf-8") < Buffer.byteLength(directGrep.text, "utf-8"));

    // Cross-file exact limit (4 matches across 2 files) vs cross-file truncation (max_results=3)
    const crossDir = path.join(ws, "cross_grep");
    await fs.mkdir(crossDir, { recursive: true });
    await fs.writeFile(path.join(crossDir, "a.txt"), "CROSS_NEEDLE 1\nother\nCROSS_NEEDLE 2\n", "utf-8");
    await fs.writeFile(path.join(crossDir, "b.txt"), "CROSS_NEEDLE 3\nCROSS_NEEDLE 4\n", "utf-8");

    const crossExact = await executeTool("search_batch", {
      queries: [{ type: "grep", path: "cross_grep", pattern: "CROSS_NEEDLE", max_results: 4 }],
    }, state);
    assert.equal(crossExact.ok, true);
    assert.ok(!crossExact.text.includes("truncated: max_results"), "Exact cross-file match count must not show truncation");
    const exactLines = [...crossExact.text.matchAll(/^\s+\d+: CROSS_NEEDLE \d$/gm)];
    assert.equal(exactLines.length, 4);

    const crossOver = await executeTool("search_batch", {
      queries: [{ type: "grep", path: "cross_grep", pattern: "CROSS_NEEDLE", max_results: 3 }],
    }, state);
    assert.equal(crossOver.ok, true);
    assert.ok(crossOver.text.includes("truncated: max_results"), "Cross-file over-limit must include truncation notice");
    const overLines = [...crossOver.text.matchAll(/^\s+\d+: CROSS_NEEDLE \d$/gm)];
    assert.equal(overLines.length, 3);

    // Secret redaction in grouped grep
    await fs.writeFile(path.join(ws, "nested", "secret_line.txt"), "TOKEN_MARKER ghp_abcdefghijklmnopqrstuvwxyz1234567890\n", "utf-8");
    const redactedGrep = await executeTool("search_batch", { queries: [{ type: "grep", path: "nested", pattern: "TOKEN_MARKER", max_results: 5 }] }, state);
    assert.ok(!redactedGrep.text.includes("ghp_abcdefghijklmnopqrstuvwxyz1234567890"));
    assert.ok(redactedGrep.text.includes("[REDACTED]"));
  });

  console.log("[PASS] S13 conditional read (visible batch round-trip, outer truncation strip, short-read/EOF, stat-fail) & cross-file grep");
}

async function testS14TraceableEditVerifyAndRecovery() {
  await withTempWs(async ({ ws, state }) => {
    const f1 = path.join(ws, "app.mjs");
    const f2 = path.join(ws, "util.mjs");
    await fs.writeFile(f1, "export const v = 1;\n", "utf-8");
    await fs.writeFile(f2, "export const u = 1;\n", "utf-8");

    // 1. write_file CAS conflict on existing file & missing file
    const r1 = await executeTool("read_file", { path: "app.mjs" }, state);
    const badHex = "0".repeat(16);
    let wfExistErr = null;
    try {
      await executeTool("write_file", { path: "app.mjs", content: "x", expected_sha256: badHex }, state);
    } catch (e) {
      wfExistErr = e;
    }
    assert.ok(wfExistErr);
    assert.equal(wfExistErr.code, "ECONFLICT");
    assert.equal(wfExistErr.meta?.outcome, "preflight_conflict");
    assert.equal(wfExistErr.meta?.retryAllowed, true);
    assert.ok(wfExistErr.message.includes("[edit_status] outcome=preflight_conflict"));

    let wfMissErr = null;
    try {
      await executeTool("write_file", { path: "no_such_file.mjs", content: "x", expected_sha256: badHex }, state);
    } catch (e) {
      wfMissErr = e;
    }
    assert.ok(wfMissErr);
    assert.equal(wfMissErr.code, "ECONFLICT");
    assert.equal(wfMissErr.meta?.outcome, "preflight_conflict");
    assert.equal(wfMissErr.meta?.retryAllowed, true);
    assert.ok(wfMissErr.message.includes("actual=missing"));

    // 2. Committed (no verify) -> outcome=committed, retryAllowed=false
    const e1 = await executeTool("edit_file", {
      path: "app.mjs",
      expected_sha256: r1.meta.sha256Short,
      target: "v = 1",
      replacement: "v = 2",
    }, state);
    assert.equal(e1.ok, true);
    assert.equal(e1.meta?.outcome, "committed");
    assert.equal(e1.meta?.retryAllowed, false);
    assert.ok(e1.text.includes("[edit_status] outcome=committed"));
    assert.ok(e1.text.includes(`chk=${e1.meta.checkpointId}`));

    // 3. Preflight CAS conflict on edit_files_batch -> outcome=preflight_conflict, retryAllowed=true
    let conflictErr = null;
    try {
      await executeTool("edit_files_batch", {
        files: [{ path: "app.mjs", expected_sha256: r1.meta.sha256Short, target: "v = 2", replacement: "v = 3" }],
      }, state);
    } catch (err) {
      conflictErr = err;
    }
    assert.ok(conflictErr);
    assert.equal(conflictErr.code, "ECONFLICT");
    assert.equal(conflictErr.meta?.outcome, "preflight_conflict");
    assert.equal(conflictErr.meta?.retryAllowed, true);
    assert.ok(conflictErr.message.includes("outcome=preflight_conflict"));
    assert.ok(conflictErr.message.includes("next=re-read_before_retry"));

    // 4. Committed + verified -> outcome=committed_verified, retryAllowed=false
    const r2 = await executeTool("read_file", { path: "app.mjs" }, state);
    const rU = await executeTool("read_file", { path: "util.mjs" }, state);
    const evPass = await executeTool("edit_files_batch", {
      files: [
        { path: "app.mjs", expected_sha256: r2.meta.sha256Short, target: "v = 2", replacement: "v = 3" },
        { path: "util.mjs", expected_sha256: rU.meta.sha256Short, target: "u = 1", replacement: "u = 2" },
      ],
      verify: "echo verify_ok",
      rollback_on_fail: true,
    }, state);
    assert.equal(evPass.ok, true);
    assert.equal(evPass.meta?.outcome, "committed_verified");
    assert.equal(evPass.meta?.retryAllowed, false);
    assert.ok(evPass.text.includes("outcome=committed_verified"));

    // 5. Commit phase failure (2nd file rename fails) -> outcome=commit_failed_rolled_back consistent in text & meta
    const origRename = fs.rename;
    const r3a = await executeTool("read_file", { path: "app.mjs" }, state);
    const r3u = await executeTool("read_file", { path: "util.mjs" }, state);
    let commitFailErr = null;
    try {
      fs.rename = async (src, dst) => {
        if (path.resolve(String(dst)) === path.resolve(f2)) {
          const err = new Error("EACCES: injected rename failure on util.mjs");
          err.code = "EACCES";
          throw err;
        }
        return origRename(src, dst);
      };
      await executeTool("edit_files_batch", {
        files: [
          { path: "app.mjs", expected_sha256: r3a.meta.sha256Short, target: "v = 3", replacement: "v = 30" },
          { path: "util.mjs", expected_sha256: r3u.meta.sha256Short, target: "u = 2", replacement: "u = 20" },
        ],
      }, state);
    } catch (err) {
      commitFailErr = err;
    } finally {
      fs.rename = origRename;
    }
    assert.ok(commitFailErr);
    assert.equal(commitFailErr.meta?.outcome, "commit_failed_rolled_back");
    assert.equal(commitFailErr.meta?.retryAllowed, true);
    assert.equal(commitFailErr.meta?.rolledBack, true);
    assert.ok(commitFailErr.message.includes("[edit_status] outcome=commit_failed_rolled_back"));
    assert.ok(!commitFailErr.message.includes("verify_failed_rolled_back"));
    assert.equal(await fs.readFile(f1, "utf-8"), "export const v = 3;\n");
    assert.equal(await fs.readFile(f2, "utf-8"), "export const u = 2;\n");

    // 6. Verify failed & kept (rollback_on_fail=false) -> retryAllowed=false
    const r3 = await executeTool("read_file", { path: "app.mjs" }, state);
    const evKept = await executeTool("edit_files_batch", {
      files: [{ path: "app.mjs", expected_sha256: r3.meta.sha256Short, target: "v = 3", replacement: "v = 4" }],
      verify: "node -e \"console.error('KEPT_FAIL'); process.exit(1)\"",
      rollback_on_fail: false,
    }, state);
    assert.equal(evKept.ok, false);
    assert.equal(evKept.meta?.outcome, "verify_failed_kept");
    assert.equal(evKept.meta?.retryAllowed, false);
    assert.ok(evKept.text.includes("outcome=verify_failed_kept"));

    // 7. Verify failed & auto-rolled back -> outcome=verify_failed_rolled_back, retryAllowed=true
    const r4 = await executeTool("read_file", { path: "app.mjs" }, state);
    const evRb = await executeTool("edit_files_batch", {
      files: [{ path: "app.mjs", expected_sha256: r4.meta.sha256Short, target: "v = 4", replacement: "v = 5" }],
      verify: "node -e \"console.error('RB_FAIL'); process.exit(1)\"",
      rollback_on_fail: true,
    }, state);
    assert.equal(evRb.ok, false);
    assert.equal(evRb.meta?.rolledBack, true);
    assert.equal(evRb.meta?.outcome, "verify_failed_rolled_back");
    assert.equal(evRb.meta?.retryAllowed, true);
    assert.ok(evRb.text.includes("outcome=verify_failed_rolled_back"));
    assert.ok(evRb.text.includes("restored=1/1"));

    // 8. Rollback failed (external file mutation during verify blocks auto-rollback -> retry=stop_manual_check)
    const r5 = await executeTool("read_file", { path: "app.mjs" }, state);
    const mutateScriptPath = path.join(ws, "mutate_fail.mjs");
    await fs.writeFile(
      mutateScriptPath,
      `import fs from "node:fs";\nfs.writeFileSync(${JSON.stringify(f1)}, "export const v = 999;\\n");\nprocess.exit(1);\n`,
      "utf-8"
    );
    const evRbFail = await executeTool("edit_files_batch", {
      files: [{ path: "app.mjs", expected_sha256: r5.meta.sha256Short, target: "v = 4", replacement: "v = 6" }],
      verify: "node mutate_fail.mjs",
      rollback_on_fail: true,
    }, state);
    assert.equal(evRbFail.ok, false);
    assert.equal(evRbFail.meta?.rolledBack, false);
    assert.equal(evRbFail.meta?.outcome, "rollback_failed");
    assert.equal(evRbFail.meta?.retryAllowed, false);
    assert.ok(evRbFail.text.includes("outcome=rollback_failed"));
    assert.ok(evRbFail.text.includes("retry=stop_manual_check"));
    assert.equal(await fs.readFile(f1, "utf-8"), "export const v = 999;\n");
  });

  // 9. Awaiting-fetch receipts in Worker DO (JOB_RUNNING / APPROVAL_REQUIRED / APPROVAL_IN_PROGRESS)
  const { createTestRelayHub } = await import("./helpers/mock-relay-do.mjs");
  const host = await createTestRelayHub({ mode: "auto" });
  const jobRes = host.hub._formatJobRunningResult("job_demo_1", "edit_files_batch", 38500);
  const jobJson = JSON.parse(jobRes.content[0].text);
  assert.equal(jobJson.status, "JOB_RUNNING");
  assert.equal(jobJson.outcome, "awaiting_fetch");
  assert.equal(jobJson.do_not_resubmit, true);

  const pendRes = await host.hub._enqueuePendingApproval({
    kind: "edit_verify",
    command: "edit_files_batch + verify: npm test",
    cwd: "",
    timeoutSec: 45,
    riskLevel: "moderate",
    reason: "验证测试",
    matchedRules: ["shell"],
    argsMeta: { toolName: "edit_files_batch", verifyCmd: "npm test", timeoutSec: 45, editSummary: "app.mjs" },
    ephemeralPayload: { kind: "edit_verify", name: "edit_files_batch", args: {}, verifyCmd: "npm test", timeoutSec: 45 },
    message: "Requires approval.",
  });
  const pendJson = JSON.parse(pendRes.content[0].text);
  assert.equal(pendJson.status, "APPROVAL_REQUIRED");
  assert.equal(pendJson.outcome, "awaiting_fetch");
  assert.equal(pendJson.do_not_resubmit, true);

  const checkPend = host.hub._checkExistingApproval(pendJson.approval_id, "Edit & Verify", "edit_verify");
  const checkPendJson = JSON.parse(checkPend.content[0].text);
  assert.equal(checkPendJson.status, "APPROVAL_REQUIRED");
  assert.equal(checkPendJson.outcome, "awaiting_fetch");
  assert.equal(checkPendJson.do_not_resubmit, true);

  host.hub.sql.exec("UPDATE approvals SET status = 'executing' WHERE id = ?", pendJson.approval_id);
  const checkExec = host.hub._checkExistingApproval(pendJson.approval_id, "Edit & Verify", "edit_verify");
  const checkExecJson = JSON.parse(checkExec.content[0].text);
  assert.equal(checkExecJson.status, "APPROVAL_IN_PROGRESS");
  assert.equal(checkExecJson.outcome, "awaiting_fetch");
  assert.equal(checkExecJson.do_not_resubmit, true);

  console.log("[PASS] S14 traceable edit/verify/commit-rollback/conflict/awaiting_fetch outcomes");
}

await testS12SchemasAndParity();
await testS13ConditionalReadAndCompactOutput();
await testS14TraceableEditVerifyAndRecovery();
console.log("ALL S12-S14 LIGHTWEIGHT TESTS PASSED!");
