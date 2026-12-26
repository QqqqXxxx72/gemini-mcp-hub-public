// Client-side compact unified diff builder (Myers diff with context folding and output caps).

const DIFF_CONTEXT_LINES = 3;
const DIFF_MAX_MYERS_D = 256;
const DIFF_MAX_MYERS_LINES = 4000;
const DIFF_MAX_OUTPUT_LINES = 120;
const DIFF_MAX_OUTPUT_CHARS = 8000;

function splitDiffLines(text) {
  if (text == null) return [];
  const s = String(text);
  if (s.length === 0) return [];
  const lines = s.split(/\r?\n/);
  if (lines.length > 0 && s.endsWith("\n") && lines[lines.length - 1] === "") {
    lines.pop();
  }
  return lines;
}

function capDiffOutput(lines) {
  let truncated = false;
  let outLines = lines;
  if (outLines.length > DIFF_MAX_OUTPUT_LINES) {
    outLines = outLines.slice(0, DIFF_MAX_OUTPUT_LINES);
    truncated = true;
  }
  let text = outLines.join("\n");
  if (truncated) {
    text += "\n... [diff truncated]";
  }
  if (text.length > DIFF_MAX_OUTPUT_CHARS) {
    text = `${text.slice(0, DIFF_MAX_OUTPUT_CHARS - 24)}\n... [diff truncated]`;
  }
  return text;
}

function computeMyersOps(midOld, midNew, prefix) {
  const n = midOld.length;
  const m = midNew.length;
  if (n === 0) {
    return Array.from({ length: m }, (_, i) => ({ type: "add", newIdx: prefix + i }));
  }
  if (m === 0) {
    return Array.from({ length: n }, (_, i) => ({ type: "del", oldIdx: prefix + i }));
  }
  if (n + m > DIFF_MAX_MYERS_LINES) return null;

  const maxD = Math.min(n + m, DIFF_MAX_MYERS_D);
  const v = new Int32Array(2 * maxD + 1);
  const offset = maxD;
  const trace = [];
  let foundD = -1;

  outer: for (let d = 0; d <= maxD; d++) {
    for (let k = -d; k <= d; k += 2) {
      let x;
      if (d === 0) {
        x = 0;
      } else if (k === -d || (k !== d && v[offset + k - 1] < v[offset + k + 1])) {
        x = v[offset + k + 1];
      } else {
        x = v[offset + k - 1] + 1;
      }
      let y = x - k;
      while (x < n && y < m && midOld[x] === midNew[y]) {
        x++;
        y++;
      }
      v[offset + k] = x;
      if (x >= n && y >= m) {
        foundD = d;
        break outer;
      }
    }
    if (d < maxD) {
      trace.push(v.slice(offset - d, offset + d + 1));
    }
  }

  if (foundD < 0) return null;

  const revOps = [];
  let x = n;
  let y = m;
  for (let d = foundD; d >= 1; d--) {
    const prev = trace[d - 1];
    const prevD = d - 1;
    const k = x - y;
    const prevK =
      k === -d || (k !== d && prev[k - 1 + prevD] < prev[k + 1 + prevD]) ? k + 1 : k - 1;
    const prevX = prev[prevK + prevD];
    const prevY = prevX - prevK;

    while (x > prevX && y > prevY) {
      x--;
      y--;
      revOps.push({ type: "eq", oldIdx: prefix + x, newIdx: prefix + y });
    }
    if (x === prevX) {
      y--;
      revOps.push({ type: "add", newIdx: prefix + y });
    } else {
      x--;
      revOps.push({ type: "del", oldIdx: prefix + x });
    }
  }

  while (x > 0 && y > 0) {
    x--;
    y--;
    revOps.push({ type: "eq", oldIdx: prefix + x, newIdx: prefix + y });
  }

  revOps.reverse();
  return revOps;
}

export function buildCompactDiff(oldText, newText, filePath) {
  const oldLines = splitDiffLines(oldText);
  const newLines = splitDiffLines(newText);

  let prefix = 0;
  while (prefix < oldLines.length && prefix < newLines.length && oldLines[prefix] === newLines[prefix]) {
    prefix++;
  }
  let suffix = 0;
  while (
    suffix < oldLines.length - prefix &&
    suffix < newLines.length - prefix &&
    oldLines[oldLines.length - 1 - suffix] === newLines[newLines.length - 1 - suffix]
  ) {
    suffix++;
  }

  const midOld = oldLines.slice(prefix, oldLines.length - suffix);
  const midNew = newLines.slice(prefix, newLines.length - suffix);
  if (midOld.length === 0 && midNew.length === 0) {
    return `--- ${filePath}\n(no changes)`;
  }

  const midOps = computeMyersOps(midOld, midNew, prefix);
  if (!midOps) {
    const fallback = [
      `--- ${filePath}`,
      `@@ -${prefix + 1},${midOld.length} +${prefix + 1},${midNew.length} @@`,
      ...midOld.slice(0, 40).map((l) => `- ${l}`),
      ...midNew.slice(0, 40).map((l) => `+ ${l}`),
    ];
    if (midOld.length > 40 || midNew.length > 40) {
      fallback.push("... [diff truncated]");
    }
    return capDiffOutput(fallback);
  }

  const preStart = Math.max(0, prefix - DIFF_CONTEXT_LINES);
  const sufEnd = Math.min(suffix, DIFF_CONTEXT_LINES);
  const allOps = [];
  for (let i = preStart; i < prefix; i++) {
    allOps.push({ type: "eq", oldIdx: i, newIdx: i });
  }
  allOps.push(...midOps);
  for (let i = 0; i < sufEnd; i++) {
    allOps.push({
      type: "eq",
      oldIdx: oldLines.length - suffix + i,
      newIdx: newLines.length - suffix + i,
    });
  }

  const changeIndices = [];
  for (let i = 0; i < allOps.length; i++) {
    if (allOps[i].type !== "eq") changeIndices.push(i);
  }

  const hunks = [];
  let gStart = changeIndices[0];
  let gEnd = changeIndices[0];
  for (let i = 1; i < changeIndices.length; i++) {
    const idx = changeIndices[i];
    if (idx - gEnd <= 2 * DIFF_CONTEXT_LINES + 1) {
      gEnd = idx;
    } else {
      hunks.push([Math.max(0, gStart - DIFF_CONTEXT_LINES), Math.min(allOps.length - 1, gEnd + DIFF_CONTEXT_LINES)]);
      gStart = idx;
      gEnd = idx;
    }
  }
  hunks.push([Math.max(0, gStart - DIFF_CONTEXT_LINES), Math.min(allOps.length - 1, gEnd + DIFF_CONTEXT_LINES)]);

  const out = [`--- ${filePath}`];
  for (const [hStart, hEnd] of hunks) {
    let oldCount = 0;
    let newCount = 0;
    let firstOldIdx = null;
    let firstNewIdx = null;

    for (let i = hStart; i <= hEnd; i++) {
      const op = allOps[i];
      if (op.type === "eq" || op.type === "del") {
        if (firstOldIdx === null) firstOldIdx = op.oldIdx;
        oldCount++;
      }
      if (op.type === "eq" || op.type === "add") {
        if (firstNewIdx === null) firstNewIdx = op.newIdx;
        newCount++;
      }
    }

    let oldBefore = 0;
    let newBefore = 0;
    for (let i = hStart - 1; i >= 0; i--) {
      if (oldBefore === 0 && allOps[i].oldIdx !== undefined) oldBefore = allOps[i].oldIdx + 1;
      if (newBefore === 0 && allOps[i].newIdx !== undefined) newBefore = allOps[i].newIdx + 1;
      if (oldBefore && newBefore) break;
    }
    if (!oldBefore && preStart > 0) oldBefore = preStart;
    if (!newBefore && preStart > 0) newBefore = preStart;

    const oldStart = firstOldIdx !== null ? firstOldIdx + 1 : oldBefore;
    const newStart = firstNewIdx !== null ? firstNewIdx + 1 : newBefore;
    out.push(`@@ -${oldStart},${oldCount} +${newStart},${newCount} @@`);

    for (let i = hStart; i <= hEnd; i++) {
      const op = allOps[i];
      if (op.type === "eq") out.push(`  ${oldLines[op.oldIdx]}`);
      else if (op.type === "del") out.push(`- ${oldLines[op.oldIdx]}`);
      else out.push(`+ ${newLines[op.newIdx]}`);
    }
  }

  return capDiffOutput(out);
}
