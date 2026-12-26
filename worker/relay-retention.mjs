// Compact O(n) bounded text retention and lossless deduplication helpers
// for Worker approval/job audit storage and batch_tools aggregation.

import { clampSurrogateBoundary, isHighSurrogate, isLowSurrogate } from "../shared/text-util.mjs";

const DEFAULT_MAX_SCAN_CHARS = 4 * 1024 * 1024;
const DEFAULT_MAX_ERROR_HITS = 8;
const MAX_ERROR_CANDIDATES = 48;
const MAX_SINGLE_LINE_WINDOW = 480;
const MAX_CONTEXT_LINE_CHARS = 240;
const MAX_ERROR_LINE_CHARS = 512;

const ERROR_LINE_RE =
  /(?:^|[\s:(\[])(?:error|err|exception|traceback|fatal|panic|failed|failure|eperm|eacces|enoent|timeout|timed out|syntaxerror|typeerror|referenceerror|assertionerror|exit(?:[_\s]?code)?\s*[:=]\s*[1-9]\d*)|===== \[\d+\/\d+\] [^\r\n]{1,100}\((?:ERROR|SKIPPED)\)/i;
const LONG_LINE_ERR_RE = /(?:ERROR|FATAL|PANIC|EXCEPTION|TRACEBACK|FAILED)(?=[:\s\-_(!=,;\]]|$)|(?:error|fatal|panic|exception|traceback|failed):/g;
const SAFE_TYPE_RE = /^[A-Za-z0-9_-]{1,24}$/;


export function utf8ByteLengthRange(str, start = 0, end = str.length) {
  let bytes = 0;
  for (let i = start; i < end; i++) {
    const c = str.charCodeAt(i);
    if (c <= 0x7f) {
      bytes += 1;
    } else if (c <= 0x7ff) {
      bytes += 2;
    } else if (isHighSurrogate(c) && i + 1 < end && isLowSurrogate(str.charCodeAt(i + 1))) {
      bytes += 4;
      i += 1;
    } else {
      bytes += 3;
    }
  }
  return bytes;
}

// Exact UTF-8 byte length of JSON.stringify(str.slice(start, end)) excluding surrounding quotes.
export function jsonEscapedUtf8BytesRange(str, start = 0, end = str.length) {
  let bytes = 0;
  for (let i = start; i < end; i++) {
    const c = str.charCodeAt(i);
    if (c === 0x22 || c === 0x5c || c === 0x08 || c === 0x09 || c === 0x0a || c === 0x0c || c === 0x0d) {
      bytes += 2;
    } else if (c < 0x20) {
      bytes += 6;
    } else if (c <= 0x7f) {
      bytes += 1;
    } else if (c <= 0x7ff) {
      bytes += 2;
    } else if (isHighSurrogate(c)) {
      if (i + 1 < end && isLowSurrogate(str.charCodeAt(i + 1))) {
        bytes += 4;
        i += 1;
      } else {
        bytes += 6;
      }
    } else if (isLowSurrogate(c)) {
      bytes += 6;
    } else {
      bytes += 3;
    }
  }
  return bytes;
}

function charCost(str, i, jsonEscaped) {
  const c = str.charCodeAt(i);
  if (isHighSurrogate(c) && i + 1 < str.length && isLowSurrogate(str.charCodeAt(i + 1))) {
    return { cost: 4, step: 2 };
  }
  if (jsonEscaped) {
    if (c === 0x22 || c === 0x5c || c === 0x08 || c === 0x09 || c === 0x0a || c === 0x0c || c === 0x0d) {
      return { cost: 2, step: 1 };
    }
    if (c < 0x20 || isHighSurrogate(c) || isLowSurrogate(c)) {
      return { cost: 6, step: 1 };
    }
  }
  if (c <= 0x7f) return { cost: 1, step: 1 };
  if (c <= 0x7ff) return { cost: 2, step: 1 };
  return { cost: 3, step: 1 };
}

function advanceByBudget(str, start, budget, jsonEscaped, maxChars = Infinity) {
  if (budget <= 0 || maxChars <= 0 || start >= str.length) return start;
  let i = clampSurrogateBoundary(str, start, true);
  let used = 0;
  let chars = 0;
  while (i < str.length) {
    const { cost, step } = charCost(str, i, jsonEscaped);
    if (used + cost > budget || chars + step > maxChars) break;
    used += cost;
    chars += step;
    i += step;
  }
  return i;
}

function retreatByBudget(str, end, budget, jsonEscaped, maxChars = Infinity) {
  if (budget <= 0 || maxChars <= 0 || end <= 0) return end;
  let i = clampSurrogateBoundary(str, end, false);
  let used = 0;
  let chars = 0;
  while (i > 0) {
    let start = i - 1;
    let step = 1;
    if (start > 0 && isLowSurrogate(str.charCodeAt(start)) && isHighSurrogate(str.charCodeAt(start - 1))) {
      start -= 1;
      step = 2;
    }
    const { cost } = charCost(str, start, jsonEscaped);
    if (used + cost > budget || chars + step > maxChars) break;
    used += cost;
    chars += step;
    i = start;
  }
  return i;
}

function mergeIntervals(intervals) {
  const valid = intervals.filter((r) => r && r[1] > r[0]);
  if (valid.length <= 1) return valid;
  valid.sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  const out = [valid[0].slice()];
  for (let i = 1; i < valid.length; i++) {
    const cur = out[out.length - 1];
    if (valid[i][0] <= cur[1]) {
      if (valid[i][1] > cur[1]) cur[1] = valid[i][1];
    } else {
      out.push(valid[i].slice());
    }
  }
  return out;
}

function collectErrorCandidates(src, maxScanChars) {
  const candidates = [];
  let stride = 1;
  let seen = 0;
  const pushHit = (start, end) => {
    seen += 1;
    if (seen % stride !== 0 && candidates.length >= MAX_ERROR_CANDIDATES) {
      // Always refresh the final slot so the latest failure stays represented.
      candidates[candidates.length - 1] = [start, end];
      return;
    }
    candidates.push([start, end]);
    if (candidates.length > MAX_ERROR_CANDIDATES) {
      const compacted = [];
      for (let k = 0; k < candidates.length; k += 2) compacted.push(candidates[k]);
      if (compacted[compacted.length - 1] !== candidates[candidates.length - 1]) {
        compacted[compacted.length - 1] = candidates[candidates.length - 1];
      }
      candidates.length = 0;
      candidates.push(...compacted);
      stride *= 2;
    }
  };

  const scanRange = (rangeStart, rangeEnd) => {
    let prevStart = -1;
    let prevEnd = -1;
    let pos = rangeStart;
    while (pos < rangeEnd) {
      let nl = src.indexOf("\n", pos);
      if (nl === -1 || nl >= rangeEnd) nl = rangeEnd;
      const lineLen = nl - pos;
      if (lineLen > 0) {
        if (lineLen <= 4096) {
          const line = src.slice(pos, nl);
          if (ERROR_LINE_RE.test(line)) {
            let s = pos;
            let e = nl;
            if (prevStart >= 0 && prevEnd > prevStart) {
              s = Math.max(prevStart, prevEnd - MAX_CONTEXT_LINE_CHARS);
            }
            if (e - pos > MAX_ERROR_LINE_CHARS) {
              e = pos + MAX_ERROR_LINE_CHARS;
            }
            if (nl < rangeEnd) {
              let nextNl = src.indexOf("\n", nl + 1);
              if (nextNl === -1 || nextNl > rangeEnd) nextNl = rangeEnd;
              const nextEnd = Math.min(nextNl, nl + 1 + MAX_CONTEXT_LINE_CHARS);
              if (nextEnd > nl + 1) e = Math.max(e, nextEnd);
            }
            pushHit(clampSurrogateBoundary(src, s, true), clampSurrogateBoundary(src, e, false));
          }
        } else {
          // Ultra-long single line: bounded non-backtracking scan inside the line.
          const line = src.slice(pos, nl);
          LONG_LINE_ERR_RE.lastIndex = 0;
          let m;
          let lineHits = 0;
          while ((m = LONG_LINE_ERR_RE.exec(line)) !== null && lineHits < 6) {
            const abs = pos + m.index;
            const s = clampSurrogateBoundary(src, Math.max(pos, abs - 120), true);
            const e = clampSurrogateBoundary(src, Math.min(nl, abs + MAX_SINGLE_LINE_WINDOW), false);
            pushHit(s, e);
            lineHits += 1;
            LONG_LINE_ERR_RE.lastIndex = Math.max(LONG_LINE_ERR_RE.lastIndex, m.index + MAX_SINGLE_LINE_WINDOW);
          }
        }
      }
      prevStart = pos;
      prevEnd = nl;
      pos = nl + 1;
    }
  };

  if (src.length <= maxScanChars) {
    scanRange(0, src.length);
  } else {
    const win = Math.floor(maxScanChars / 3);
    scanRange(0, win);
    const midStart = Math.max(win, Math.floor((src.length - win) / 2));
    scanRange(midStart, Math.min(src.length, midStart + win));
    scanRange(Math.max(midStart + win, src.length - win), src.length);
  }
  return candidates;
}

function selectRepresentativeHits(candidates, maxHits) {
  if (candidates.length <= maxHits) return candidates;
  const chosen = [];
  const step = (candidates.length - 1) / (maxHits - 1);
  let lastIdx = -1;
  for (let i = 0; i < maxHits; i++) {
    const idx = Math.round(i * step);
    if (idx !== lastIdx && idx < candidates.length) {
      chosen.push(candidates[idx]);
      lastIdx = idx;
    }
  }
  return chosen;
}

function snapHeadNewline(src, start, end) {
  const minKeep = start + Math.floor((end - start) * 0.5);
  const searchFloor = Math.max(minKeep, end - 512);
  const nl = src.lastIndexOf("\n", end - 1);
  return nl >= searchFloor ? nl + 1 : end;
}

function snapTailNewline(src, start, end) {
  const maxStart = end - Math.floor((end - start) * 0.5);
  const searchCeil = Math.min(maxStart, start + 512);
  const nl = src.indexOf("\n", start);
  return nl >= start && nl < searchCeil ? nl + 1 : start;
}

const READ_TAG_CREDENTIAL_RE = /\b(?:read_tag|read_token):(?:full|L\d+-\d+):[0-9a-f]{16,64}\b/gi;

export function stripReadTagsOnTruncation(text) {
  return String(text ?? "").replace(READ_TAG_CREDENTIAL_RE, "[read_tag omitted]");
}

function formatNonTextNotice(nonTextCounts) {
  if (!nonTextCounts || !nonTextCounts.size) return "";
  const parts = [];
  for (const [k, v] of nonTextCounts.entries()) {
    parts.push(`${k} x${v}`);
  }
  return `omitted non-text content: ${parts.join(", ")}`;
}

function measureCost(str, jsonEscaped) {
  return jsonEscaped ? jsonEscapedUtf8BytesRange(str) : utf8ByteLengthRange(str);
}

function renderRetained(src, merged, capLabel, nonTextNotice) {
  const totalSrcBytes = utf8ByteLengthRange(src);
  let retainedBytes = 0;
  for (const [s, e] of merged) retainedBytes += utf8ByteLengthRange(src, s, e);
  const totalOmittedBytes = Math.max(0, totalSrcBytes - retainedBytes);
  const parts = [];
  let cursor = 0;
  for (const [s, e] of merged) {
    if (s > cursor) {
      const gapBytes = utf8ByteLengthRange(src, cursor, s);
      if (gapBytes > 0) parts.push(`\n... [omitted ${gapBytes} UTF-8 bytes] ...\n`);
    }
    parts.push(src.slice(s, e));
    cursor = e;
  }
  if (cursor < src.length) {
    const gapBytes = utf8ByteLengthRange(src, cursor, src.length);
    if (gapBytes > 0) parts.push(`\n... [omitted ${gapBytes} UTF-8 bytes] ...\n`);
  }
  if (totalOmittedBytes > 0) {
    const suffix = nonTextNotice ? `; ${nonTextNotice}` : "";
    parts.push(`\n[truncated due to ${capLabel}; omitted ${totalOmittedBytes} UTF-8 bytes${suffix}]`);
  } else if (nonTextNotice) {
    parts.push(`\n[${nonTextNotice}]`);
  }
  return parts.join("");
}

function clampSingleIntervalCost(src, s, e, maxCost, jsonEscaped, maxChars = Infinity) {
  const clampedEnd = advanceByBudget(src, s, maxCost, jsonEscaped, maxChars);
  return Math.min(e, clampedEnd);
}

export function retainLogText({
  text,
  maxBytes = Infinity,
  maxChars = Infinity,
  jsonEscaped = false,
  capLabel = "256KB approval storage cap",
  nonTextCounts = null,
  maxErrorHits = DEFAULT_MAX_ERROR_HITS,
  maxScanChars = DEFAULT_MAX_SCAN_CHARS,
}) {
  const rawSrc = String(text ?? "");
  const nonTextNotice = formatNonTextNotice(nonTextCounts);
  const hasFiniteBytes = Number.isFinite(maxBytes);
  const hasFiniteChars = Number.isFinite(maxChars);
  // Natural UTF-8 upper bound for a string capped by UTF-16 code units (avoid Infinity arithmetic).
  const effMaxBytes = hasFiniteBytes
    ? maxBytes
    : hasFiniteChars
      ? Math.max(0, maxChars) * (jsonEscaped ? 6 : 3)
      : Number.MAX_SAFE_INTEGER;
  const baseCost = measureCost(rawSrc, jsonEscaped);
  if (baseCost <= effMaxBytes && rawSrc.length <= maxChars && !nonTextNotice) {
    return rawSrc;
  }
  if (baseCost <= effMaxBytes && rawSrc.length <= maxChars && nonTextNotice) {
    const withNotice = `${rawSrc}\n[${nonTextNotice}]`;
    if (measureCost(withNotice, jsonEscaped) <= effMaxBytes && withNotice.length <= maxChars) {
      return withNotice;
    }
  }

  // Reserve space for markers (worst-case digit expansion + trailer + non-text notice).
  const perGapOverhead = 48;
  const trailerOverhead = 96 + capLabel.length + (nonTextNotice ? nonTextNotice.length + 4 : 0);
  if (effMaxBytes <= trailerOverhead + 16 || maxChars <= trailerOverhead + 16) {
    const fallback = nonTextNotice ? `[${nonTextNotice}]` : `[truncated due to ${capLabel}]`;
    const end = advanceByBudget(fallback, 0, Math.max(0, effMaxBytes), jsonEscaped, Math.max(0, maxChars));
    return fallback.slice(0, end);
  }

  // Strip reusable conditional-read tags before any lossy truncation so partial/omitted bodies can never be skipped.
  const src = stripReadTagsOnTruncation(rawSrc);
  const rawCandidates = collectErrorCandidates(src, maxScanChars);
  const errHits = selectRepresentativeHits(rawCandidates, maxErrorHits);
  const maxGaps = errHits.length + 2;
  const reserved = trailerOverhead + maxGaps * perGapOverhead;
  const effByteBudget = Math.max(0, effMaxBytes - reserved);
  const effCharBudget = hasFiniteChars ? Math.max(0, maxChars - reserved) : Infinity;

  let headBudgetBytes;
  let tailBudgetBytes;
  let errBudgetBytes = 0;
  let headBudgetChars = Infinity;
  let tailBudgetChars = Infinity;

  if (errHits.length > 0) {
    const errPerHit = Math.min(2048, Math.max(512, Math.floor((effByteBudget * 0.25) / errHits.length)));
    errBudgetBytes = Math.min(Math.floor(effByteBudget * 0.35), errHits.length * errPerHit);
    headBudgetBytes = Math.floor((effByteBudget - errBudgetBytes) * 0.45);
    tailBudgetBytes = effByteBudget - errBudgetBytes - headBudgetBytes;
    if (Number.isFinite(effCharBudget)) {
      const errChars = Math.min(effCharBudget * 0.35, errHits.length * 1024);
      headBudgetChars = Math.floor((effCharBudget - errChars) * 0.45);
      tailBudgetChars = Math.floor(effCharBudget - errChars - headBudgetChars);
    }
  } else {
    headBudgetBytes = Math.floor(effByteBudget * 0.6);
    tailBudgetBytes = effByteBudget - headBudgetBytes;
    if (Number.isFinite(effCharBudget)) {
      headBudgetChars = Math.floor(effCharBudget * 0.6);
      tailBudgetChars = effCharBudget - headBudgetChars;
    }
  }

  const rawErrIntervals = [];
  if (errHits.length > 0) {
    let usedErrBytes = 0;
    const maxPerHit = Math.max(256, Math.floor(errBudgetBytes / errHits.length));
    for (const [hs, he] of errHits) {
      const e = clampSingleIntervalCost(src, hs, he, maxPerHit, jsonEscaped, 1024);
      if (e > hs) {
        rawErrIntervals.push([hs, e]);
        usedErrBytes += jsonEscaped ? jsonEscapedUtf8BytesRange(src, hs, e) : utf8ByteLengthRange(src, hs, e);
      }
    }
    const unusedErr = Math.max(0, errBudgetBytes - usedErrBytes);
    if (unusedErr > 0) {
      headBudgetBytes += Math.floor(unusedErr * 0.5);
      tailBudgetBytes += unusedErr - Math.floor(unusedErr * 0.5);
    }
  }

  let headEnd = snapHeadNewline(src, 0, advanceByBudget(src, 0, headBudgetBytes, jsonEscaped, headBudgetChars));
  let tailStart = snapTailNewline(src, retreatByBudget(src, src.length, tailBudgetBytes, jsonEscaped, tailBudgetChars), src.length);

  // If unused budget remains from line-snapping, leave room safe without overflowing.
  let merged = mergeIntervals([[0, headEnd], ...rawErrIntervals, [tailStart, src.length]]);
  let rendered = renderRetained(src, merged, capLabel, nonTextNotice);
  let cost = measureCost(rendered, jsonEscaped);

  // Tight convergence loop (normally 0 iterations) to guarantee exact budget compliance.
  for (let attempt = 0; attempt < 6 && (cost > effMaxBytes || rendered.length > maxChars); attempt++) {
    const excessBytes = hasFiniteBytes ? Math.max(0, cost - effMaxBytes) : 0;
    const excessChars = hasFiniteChars ? Math.max(0, rendered.length - maxChars) : 0;
    const trimBytes = excessBytes > 0 ? excessBytes + 32 : 0;
    const trimChars = excessChars > 0 ? excessChars + 32 : 0;

    const headLen = headEnd;
    const tailLen = src.length - tailStart;
    if (tailLen >= headLen && tailLen > 0) {
      const curTailCost = jsonEscaped
        ? jsonEscapedUtf8BytesRange(src, tailStart, src.length)
        : utf8ByteLengthRange(src, tailStart, src.length);
      const nextTailBudget = Math.max(0, curTailCost - Math.ceil(trimBytes * 0.6));
      tailStart = retreatByBudget(src, src.length, nextTailBudget, jsonEscaped, Math.max(0, tailLen - Math.ceil(trimChars * 0.6)));
    }
    if (headEnd > 0) {
      const curHeadCost = jsonEscaped
        ? jsonEscapedUtf8BytesRange(src, 0, headEnd)
        : utf8ByteLengthRange(src, 0, headEnd);
      const nextHeadBudget = Math.max(0, curHeadCost - Math.ceil(trimBytes * 0.6));
      headEnd = advanceByBudget(src, 0, nextHeadBudget, jsonEscaped, Math.max(0, headEnd - Math.ceil(trimChars * 0.6)));
    }
    // If still tight on later attempts, drop extra middle error spans starting from the middle.
    if (attempt >= 2 && rawErrIntervals.length > 1) {
      rawErrIntervals.splice(Math.floor(rawErrIntervals.length / 2), 1);
    } else if (attempt >= 4 && rawErrIntervals.length > 0 && headEnd === 0 && tailStart === src.length) {
      rawErrIntervals.length = 0;
    }
    merged = mergeIntervals([[0, headEnd], ...rawErrIntervals, [tailStart, src.length]]);
    rendered = renderRetained(src, merged, capLabel, nonTextNotice);
    cost = measureCost(rendered, jsonEscaped);
  }

  return rendered;
}

export function isPlainTextContentBlock(block) {
  if (!block || typeof block !== "object" || Array.isArray(block)) return false;
  if (block.type !== "text" || typeof block.text !== "string") return false;
  for (const k of Object.keys(block)) {
    if (k !== "type" && k !== "text") return false;
  }
  return true;
}

function recordNonTextType(counts, rawType) {
  const clean = typeof rawType === "string" && SAFE_TYPE_RE.test(rawType) ? rawType : "other";
  counts.set(clean, (counts.get(clean) || 0) + 1);
}

export function compactResultForJsonCap({
  ok,
  text,
  content,
  maxBytes,
  capLabel = "256KB approval storage cap",
}) {
  const baseObj = { ok: Boolean(ok), text: String(text ?? ""), content };
  const baseJson = JSON.stringify(baseObj);
  if (utf8ByteLengthRange(baseJson) <= maxBytes) {
    return baseJson;
  }

  const rawText = baseObj.text;
  // 1) Lossless deduplication of redundant plain-text content blocks.
  if (Array.isArray(content) && content.length > 0) {
    const seenPlain = new Set();
    const deduped = [];
    let droppedAny = false;
    for (const blk of content) {
      if (isPlainTextContentBlock(blk)) {
        if (seenPlain.has(blk.text)) {
          droppedAny = true;
          continue;
        }
        seenPlain.add(blk.text);
      }
      deduped.push(blk);
    }

    // 1a) If all blocks are plain-text matching rawText (or a single unique plain-text when rawText is empty),
    // collapse content to null so both direct `.text` readers and `_toMcpResult` retain full text.
    if (deduped.length === 1 && isPlainTextContentBlock(deduped[0]) && (!rawText || deduped[0].text === rawText)) {
      const collapsed = JSON.stringify({ ok: baseObj.ok, text: rawText || deduped[0].text, content: null });
      if (utf8ByteLengthRange(collapsed) <= maxBytes) return collapsed;
    }

    // 1b) If rawText duplicates one of the retained plain-text blocks in content, clear redundant rawText
    // without removing any unique content block (`_toMcpResult` prefers non-empty content).
    const canClearRawText = Boolean(rawText) && seenPlain.has(rawText);
    if (droppedAny || canClearRawText) {
      const candObj = {
        ok: baseObj.ok,
        text: canClearRawText ? "" : rawText,
        content: deduped,
      };
      const candJson = JSON.stringify(candObj);
      if (utf8ByteLengthRange(candJson) <= maxBytes) return candJson;
    }
  }

  // 2) Body text retention: gather unique visible text in order (never copying extra metadata or non-text fields).
  const textParts = [];
  const seenText = new Set();
  const nonTextCounts = new Map();
  const addTextPart = (s) => {
    if (!s || seenText.has(s)) return;
    seenText.add(s);
    textParts.push(s);
  };
  if (rawText) addTextPart(rawText);
  if (Array.isArray(content)) {
    for (const blk of content) {
      if (isPlainTextContentBlock(blk)) {
        addTextPart(blk.text);
      } else if (blk && typeof blk === "object" && !Array.isArray(blk) && blk.type === "text" && typeof blk.text === "string") {
        addTextPart(blk.text);
        recordNonTextType(nonTextCounts, "text-metadata");
      } else if (blk !== null && blk !== undefined) {
        recordNonTextType(nonTextCounts, blk?.type);
      }
    }
  }
  const combinedText = textParts.join("\n\n");
  const envelopeOverhead = utf8ByteLengthRange(JSON.stringify({ ok: baseObj.ok, text: "", content: null }));
  const bodyJsonBudget = Math.max(0, maxBytes - envelopeOverhead);
  const retained = retainLogText({
    text: combinedText,
    maxBytes: bodyJsonBudget,
    jsonEscaped: true,
    capLabel,
    nonTextCounts: nonTextCounts.size > 0 ? nonTextCounts : null,
  });
  let finalJson = JSON.stringify({ ok: baseObj.ok, text: retained, content: null });
  if (utf8ByteLengthRange(finalJson) > maxBytes) {
    // Final guaranteed safety clamp for extreme edge budgets.
    const end = advanceByBudget(retained, 0, Math.max(0, bodyJsonBudget), true);
    finalJson = JSON.stringify({ ok: baseObj.ok, text: retained.slice(0, end), content: null });
  }
  return finalJson;
}
