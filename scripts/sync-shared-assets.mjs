// Single-source-of-truth asset synchronizer.
// Keeps browser-served static copies byte-identical to shared ES modules without manual edits.

import fs from "node:fs/promises";
import path from "node:path";

const ROOT = path.resolve(import.meta.dirname, "..");

const SYNC_PAIRS = [
  {
    src: path.join(ROOT, "shared", "domain-policy.mjs"),
    dst: path.join(ROOT, "public", "domain-policy.js"),
    label: "shared/domain-policy.mjs -> public/domain-policy.js",
  },
];

export async function checkOrSyncSharedAssets({ checkOnly = false } = {}) {
  const drifted = [];
  const synced = [];
  for (const pair of SYNC_PAIRS) {
    const srcBuf = await fs.readFile(pair.src);
    let dstBuf = null;
    try {
      dstBuf = await fs.readFile(pair.dst);
    } catch (err) {
      if (err?.code !== "ENOENT") throw err;
    }
    if (dstBuf && srcBuf.equals(dstBuf)) {
      continue;
    }
    if (checkOnly) {
      drifted.push(pair.label);
      continue;
    }
    await fs.mkdir(path.dirname(pair.dst), { recursive: true });
    await fs.writeFile(pair.dst, srcBuf);
    synced.push(pair.label);
  }
  return { drifted, synced };
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(import.meta.filename);
if (isMain) {
  const checkOnly = process.argv.includes("--check");
  const { drifted, synced } = await checkOrSyncSharedAssets({ checkOnly });
  if (checkOnly && drifted.length > 0) {
    console.error(`[sync-shared-assets] Drift detected:\n- ${drifted.join("\n- ")}\nRun: npm run sync:assets`);
    process.exit(1);
  }
  if (synced.length > 0) {
    console.log(`[sync-shared-assets] Synced:\n- ${synced.join("\n- ")}`);
  }
}
