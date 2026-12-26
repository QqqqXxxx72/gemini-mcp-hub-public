// Pure JS lightweight RTK-inspired terminal output compactor.
// Zero external binaries; read-only command classification only.

import { clampSurrogateBoundary } from "../shared/text-util.mjs";

export const COMPACTED_TRAILER = "... [compacted; rerun with compact=false for full output]";

const DEFAULT_MAX_CHARS = 12000;
const SHORT_TEXT_THRESHOLD = 2500;
const SHORT_LINE_THRESHOLD = 35;
const MIN_PASS_RUN_TO_FOLD = 4;

// Order matters: strip OSC (may terminate with BEL or ST `\x1b\\`) before 2-byte ESC sequences.
const OSC_RE = /\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g;
const CSI_RE = /\x1b\[[0-?]*[ -/]*[@-~]/g;
const CSI_8BIT_RE = /\x9b[0-?]*[ -/]*[@-~]/g;
const ESC_SHORT_RE = /\x1b(?:[@-Z\\-_]|[\(\)\*\+][0-9A-Za-z])/g;

export function stripAnsi(text) {
  const s = String(text ?? "");
  if (!s || (s.indexOf("\x1b") === -1 && s.indexOf("\x9b") === -1)) {
    return s;
  }
  return s.replace(OSC_RE, "").replace(CSI_RE, "").replace(CSI_8BIT_RE, "").replace(ESC_SHORT_RE, "");
}

function normalizeTextAndCr(rawText) {
  const stripped = stripAnsi(rawText).replace(/\r\n/g, "\n");
  if (stripped.indexOf("\r") === -1) {
    return { text: stripped, crCollapsed: false };
  }
  const rawLines = stripped.split("\n");
  let crCollapsed = false;
  for (let i = 0; i < rawLines.length; i++) {
    const line = rawLines[i];
    if (line.indexOf("\r") === -1) continue;
    const frames = line.split("\r");
    let nonEmptyCount = 0;
    let lastNonEmpty = "";
    for (let j = 0; j < frames.length; j++) {
      if (frames[j].length > 0) {
        nonEmptyCount++;
        lastNonEmpty = frames[j];
      }
    }
    if (nonEmptyCount >= 2) {
      crCollapsed = true;
    }
    rawLines[i] = lastNonEmpty;
  }
  return { text: rawLines.join("\n"), crCollapsed };
}

function hasUnquotedChain(cmd) {
  let quote = null;
  for (let i = 0; i < cmd.length; i++) {
    const ch = cmd[i];
    if (quote) {
      if (ch === "\\" && quote === '"' && i + 1 < cmd.length) {
        i++;
        continue;
      }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === "\\" && i + 1 < cmd.length) {
      i++;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      continue;
    }
    if (ch === ";" || ch === "|") return true;
    if (ch === "&" && cmd[i + 1] === "&") return true;
  }
  return false;
}

function tokenizeCommand(cmd) {
  const tokens = [];
  let current = "";
  let quote = null;
  let hasToken = false;
  for (let i = 0; i < cmd.length; i++) {
    const ch = cmd[i];
    if (quote) {
      if (ch === "\\" && quote === '"' && i + 1 < cmd.length) {
        current += cmd[++i];
        continue;
      }
      if (ch === quote) {
        quote = null;
      } else {
        current += ch;
      }
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      hasToken = true;
      continue;
    }
    if (/\s/.test(ch)) {
      if (hasToken) {
        tokens.push(current);
        current = "";
        hasToken = false;
      }
      continue;
    }
    current += ch;
    hasToken = true;
  }
  if (hasToken) tokens.push(current);
  return tokens;
}

function normalizeExeName(token) {
  const raw = String(token || "");
  const slashIdx = Math.max(raw.lastIndexOf("/"), raw.lastIndexOf("\\"));
  const base = slashIdx >= 0 ? raw.slice(slashIdx + 1) : raw;
  return base.replace(/\.(?:exe|cmd|bat)$/i, "").toLowerCase();
}

const GIT_GLOBAL_VALUE_FLAGS = new Set([
  "-C",
  "-c",
  "--git-dir",
  "--work-tree",
  "--namespace",
  "--exec-path",
  "--super-prefix",
  "--config-env",
]);

const GIT_OTHER_SUBCOMMANDS = new Set([
  "push",
  "pull",
  "fetch",
  "clone",
  "checkout",
  "switch",
  "rebase",
  "merge",
  "add",
  "commit",
]);

const NPM_INSTALL_SUBCOMMANDS = new Set(["install", "i", "ci", "update", "audit", "add"]);
const CARGO_SUBCOMMANDS = new Set(["test", "check", "build", "clippy", "run"]);

export function detectCommandFamily(command) {
  let s = String(command || "").trim();
  if (!s) return "generic";

  const stripTrailingRedir = (str) => str.replace(/(?:\s+(?:2>&1|1>&2))+\s*$/, "").trim();
  s = stripTrailingRedir(s);

  // Unwrap leading simple env assignments / cd / pushd prefixes (read-only parsing only).
  for (let pass = 0; pass < 8; pass++) {
    const prev = s;
    s = s.replace(/^\$env:[A-Za-z_][A-Za-z0-9_]*\s*=\s*(?:"[^"]*"|'[^']*'|[^;\s]+)\s*;\s*/i, "").trim();
    s = s.replace(/^(?:cd|pushd)(?:\s+\/d)?\s+(?:"[^"]*"|'[^']*'|[^\s;&|]+)\s*(?:&&|;)\s*/i, "").trim();
    s = s.replace(/^[A-Za-z_][A-Za-z0-9_]*=(?:"[^"]*"|'[^']*'|[^\s]+)\s+/, "").trim();
    if (s === prev) break;
  }
  s = stripTrailingRedir(s);
  if (!s || hasUnquotedChain(s)) return "generic";

  let tokens = tokenizeCommand(s);
  if (tokens.length === 0) return "generic";

  // Unwrap runner prefixes (npx, pnpm exec/dlx, yarn dlx/exec, bunx, uv run, poetry run, python -m).
  for (let pass = 0; pass < 6 && tokens.length > 0; pass++) {
    const head = normalizeExeName(tokens[0]);
    if (head === "npx" || head === "bunx") {
      let i = 1;
      while (i < tokens.length && tokens[i].startsWith("-")) {
        const f = tokens[i];
        i++;
        if (f === "-p" || f === "--package" || f === "-c" || f === "--call") {
          i++;
        }
      }
      tokens = tokens.slice(i);
      continue;
    }
    if ((head === "pnpm" || head === "yarn") && tokens.length >= 2 && /^(?:exec|dlx)$/i.test(tokens[1])) {
      tokens = tokens.slice(2);
      continue;
    }
    if ((head === "uv" || head === "poetry") && tokens.length >= 2 && tokens[1].toLowerCase() === "run") {
      tokens = tokens.slice(2);
      continue;
    }
    if (head === "yarn" && tokens.length >= 2 && /^(?:vitest|jest|mocha|tsc|eslint)$/i.test(tokens[1])) {
      tokens = tokens.slice(1);
      continue;
    }
    if ((head === "python" || head === "python3" || head === "py") && tokens.length >= 3 && tokens[1] === "-m") {
      const mod = normalizeExeName(tokens[2]);
      if (mod === "pytest" || mod === "py.test") return "pytest";
      return "generic";
    }
    break;
  }

  if (tokens.length === 0) return "generic";
  const bin = normalizeExeName(tokens[0]);
  const args = tokens.slice(1);

  if (bin === "git") {
    let i = 0;
    while (i < args.length && args[i].startsWith("-")) {
      const f = args[i];
      if (GIT_GLOBAL_VALUE_FLAGS.has(f)) {
        i += 2;
      } else {
        i += 1;
      }
    }
    const sub = String(args[i] || "").toLowerCase();
    const subArgs = args.slice(i + 1);
    if (sub === "status") return "git-status";
    if (sub === "log") {
      if (subArgs.some((a) => a === "-p" || a === "--patch" || a === "-u")) return "git-diff";
      return "git-log";
    }
    if (sub === "diff" || sub === "show") return "git-diff";
    if (GIT_OTHER_SUBCOMMANDS.has(sub)) return "git-other";
    return "generic";
  }

  if (bin === "node") {
    return args.includes("--test") ? "js-test" : "generic";
  }
  if (bin === "vitest" || bin === "jest" || bin === "mocha") return "js-test";
  if (bin === "tsc") return "tsc";
  if (bin === "eslint") return "eslint";
  if (bin === "pytest" || bin === "py.test") return "pytest";

  if (bin === "npm" || bin === "pnpm" || bin === "yarn" || bin === "bun") {
    let i = 0;
    while (i < args.length && args[i].startsWith("-")) {
      const f = args[i];
      i++;
      if (f === "--prefix" || f === "-C" || f === "--filter" || f === "--cwd") {
        i++;
      }
    }
    const sub = String(args[i] || "").toLowerCase();
    const next = String(args[i + 1] || "").toLowerCase();
    if (sub === "test" || sub === "t") return "js-test";
    if (sub === "run" || sub === "run-script") {
      if (next.startsWith("test")) return "js-test";
      if (next === "typecheck" || next.startsWith("typecheck:") || next === "tsc") return "tsc";
      if (next === "lint" || next.startsWith("lint:") || next === "eslint") return "eslint";
      return "generic";
    }
    if (bin !== "bun" && NPM_INSTALL_SUBCOMMANDS.has(sub)) return "npm-install";
    if (bin === "pnpm" || bin === "yarn") {
      if (sub.startsWith("test")) return "js-test";
      if (sub === "typecheck" || sub.startsWith("typecheck:")) return "tsc";
      if (sub === "lint" || sub.startsWith("lint:")) return "eslint";
    }
    return "generic";
  }

  if (bin === "cargo") {
    let i = 0;
    while (i < args.length && (args[i].startsWith("+") || args[i].startsWith("-"))) {
      i++;
    }
    const sub = String(args[i] || "").toLowerCase();
    if (CARGO_SUBCOMMANDS.has(sub)) return "cargo";
    return "generic";
  }

  return "generic";
}

function isZeroErrorSummary(line) {
  if (
    /\b[1-9]\d*\s+(?:errors?|failures?|failed|problems?)\b/i.test(line) ||
    /\b(?:fail(?:ed)?|errors?)\s*[:=]\s*[1-9]\d*\b/i.test(line) ||
    /^\s*(?:#|ℹ)\s*fail\s+[1-9]\d*\b/i.test(line)
  ) {
    return false;
  }
  return (
    /\b(?:0|no)\s+(?:errors?|failures?|failed|problems?)\b/i.test(line) ||
    /\b(?:fail(?:ed)?|errors?)\s*[:=]\s*0\b/i.test(line) ||
    /^\s*(?:#|ℹ)\s*fail\s+0\b/i.test(line) ||
    /^\s*0\s+fail(?:ed|ing)?\b/i.test(line)
  );
}

const ERROR_LINE_RE =
  /\b(?:not ok|fail(?:ed|ure)?|error|exception|traceback|assertionerror|syntaxerror|typeerror|referenceerror|panic:|npm err!|npm error|fatal)\b|\bTS\d{4}:|\berror\[E\d+\]|^FAILED\b|^\s*[✗×✖]\s|^E\s{2,}|\bCONFLICT\b|\bpanicked at\b/i;

const ERROR_CONTEXT_RE = /^\s*(?:at\s+|-->|caused by:|#|\^+|\|+|\d+\s*\|)|^\s*=\s*(?:note|help):/i;

const NOISY_PASS_RE =
  /^(?:\s*(?:ok\s+\d+\b|[✓✔√](?:\s|$)|PASS(?:\s|$)|\[PASS\]|passed\b|\.{3,}\s*$|test\s+.*\.\.\.\s*ok\s*$))|^\s*(?:Compiling|Downloading|Downloaded|Fetching|Checking|Updating)\s+/i;

export function isErrorLine(line) {
  if (!line || isZeroErrorSummary(line)) return false;
  return ERROR_LINE_RE.test(line);
}

function isErrorContextLine(line) {
  return Boolean(line) && ERROR_CONTEXT_RE.test(line);
}

function isNoisyPassLine(line) {
  return Boolean(line) && NOISY_PASS_RE.test(line);
}

function pushCapped(out, label, items, limit) {
  if (items.length === 0) return;
  out.push(`${label} (${items.length}):`);
  const show = Math.min(items.length, limit);
  for (let i = 0; i < show; i++) out.push(`  ${items[i]}`);
  if (items.length > show) {
    out.push(`  ... (+${items.length - show} more)`);
  }
}

function splitStderr(text) {
  if (text.startsWith("[stderr]\n")) {
    return { stdout: "", stderr: text.slice("[stderr]\n".length), hasStderr: true };
  }
  const idx = text.indexOf("\n[stderr]\n");
  if (idx === -1) {
    return { stdout: text, stderr: "", hasStderr: false };
  }
  return {
    stdout: text.slice(0, idx),
    stderr: text.slice(idx + "\n[stderr]\n".length),
    hasStderr: true,
  };
}

function compactGitStatus(stdout) {
  const lines = stdout.split("\n");
  const hasHints = lines.some((l) => /^\s*\(use "git /i.test(l));
  if (lines.length <= 12 && stdout.length <= 800 && !hasHints) {
    return { text: stdout, compacted: false };
  }

  const nonEmpty = lines.filter((l) => l.trim().length > 0);
  const shortMatches = nonEmpty.filter((l) => /^(?:## |[MADRCU?! ]{2}\s+)/.test(l));
  const isShortFormat = nonEmpty.length > 0 && shortMatches.length / nonEmpty.length >= 0.7;

  if (isShortFormat) {
    if (lines.length <= 25) return { text: stdout, compacted: false };
    const headers = [];
    const conflicts = [];
    const staged = [];
    const modified = [];
    const untracked = [];
    const other = [];
    for (const line of lines) {
      if (!line.trim()) continue;
      if (line.startsWith("## ")) {
        headers.push(line);
      } else if (/^(?:UU|AA|DD|AU|UA|DU|UD)\s/.test(line)) {
        conflicts.push(line);
      } else if (line.startsWith("?? ")) {
        untracked.push(line.slice(3));
      } else if (/^[MADRCU?! ]{2}\s/.test(line)) {
        const x = line[0];
        const y = line[1];
        if (x !== " " && x !== "?") staged.push(line);
        if (y !== " " && y !== "?") modified.push(line);
        if ((x === " " || x === "?") && (y === " " || y === "?")) other.push(line);
      } else {
        other.push(line);
      }
    }
    const out = [...headers];
    pushCapped(out, "Conflicts", conflicts, 30);
    pushCapped(out, "Staged", staged, 20);
    pushCapped(out, "Modified", modified, 20);
    pushCapped(out, "Untracked", untracked, 15);
    for (const l of other) out.push(l);
    return { text: out.join("\n"), compacted: out.length < nonEmpty.length };
  }

  const headers = [];
  const conflicts = [];
  const staged = [];
  const modified = [];
  const untracked = [];
  const other = [];
  let section = "header";
  let droppedHints = false;

  for (const rawLine of lines) {
    const line = rawLine.trimEnd();
    const trimmed = line.trim();
    if (!trimmed) continue;
    if (/^\(use "git /i.test(trimmed)) {
      droppedHints = true;
      continue;
    }
    if (/^Changes to be committed:/i.test(trimmed)) {
      section = "staged";
      continue;
    }
    if (/^Changes not staged for commit:/i.test(trimmed)) {
      section = "unstaged";
      continue;
    }
    if (/^Untracked files:/i.test(trimmed)) {
      section = "untracked";
      continue;
    }
    if (/^Unmerged paths:/i.test(trimmed)) {
      section = "conflicts";
      continue;
    }
    if (/^(?:On branch|HEAD detached|Your branch|You are currently|All conflicts fixed|nothing to commit|nothing added|no changes added)/i.test(trimmed)) {
      headers.push(trimmed);
      section = "header";
      continue;
    }
    if (section === "conflicts" || /^(?:both modified|both added|both deleted|deleted by us|deleted by them|added by us|added by them):/i.test(trimmed)) {
      conflicts.push(trimmed);
    } else if (section === "staged") {
      staged.push(trimmed);
    } else if (section === "unstaged") {
      modified.push(trimmed);
    } else if (section === "untracked") {
      untracked.push(trimmed);
    } else {
      other.push(trimmed);
    }
  }

  const out = [...headers];
  pushCapped(out, "Conflicts", conflicts, 30);
  pushCapped(out, "Staged", staged, 20);
  pushCapped(out, "Modified", modified, 20);
  pushCapped(out, "Untracked", untracked, 15);
  for (const l of other) out.push(l);

  const compacted = droppedHints || out.length < nonEmpty.length;
  return { text: compacted ? out.join("\n") : stdout, compacted };
}

function compactGitDate(rawDate) {
  const s = String(rawDate || "").trim();
  const iso = s.match(/^(\d{4}-\d{2}-\d{2})/);
  if (iso) return iso[1];
  const d = Date.parse(s);
  if (Number.isFinite(d)) {
    const dt = new Date(d);
    const yyyy = dt.getUTCFullYear();
    const mm = String(dt.getUTCMonth() + 1).padStart(2, "0");
    const dd = String(dt.getUTCDate()).padStart(2, "0");
    return `${yyyy}-${mm}-${dd}`;
  }
  return s.slice(0, 20);
}

function compactGitLog(stdout) {
  const lines = stdout.split("\n");
  const commitStarts = [];
  for (let i = 0; i < lines.length; i++) {
    if (/^commit\s+[0-9a-f]{7,40}\b/.test(lines[i])) commitStarts.push(i);
  }

  if (commitStarts.length >= 2 || (commitStarts.length === 1 && lines.length > 15)) {
    const out = [];
    for (let p = 0; p < commitStarts[0]; p++) {
      if (lines[p].trim()) out.push(lines[p]);
    }
    const maxCommits = 30;
    const total = commitStarts.length;
    const keep = Math.min(total, maxCommits);
    for (let c = 0; c < keep; c++) {
      const start = commitStarts[c];
      const end = c + 1 < total ? commitStarts[c + 1] : lines.length;
      const headMatch = lines[start].match(/^commit\s+([0-9a-f]{7,40})(?:\s+(\([^)]+\)))?/);
      const shortHash = headMatch ? headMatch[1].slice(0, 8) : lines[start].slice(7, 15);
      const refs = headMatch && headMatch[2] ? `${headMatch[2]} ` : "";
      let author = "";
      let date = "";
      let subject = "";
      let statSummary = "";
      let pastHeaders = false;
      for (let j = start + 1; j < end; j++) {
        const l = lines[j];
        const trimmed = l.trim();
        if (!pastHeaders) {
          if (!trimmed) {
            pastHeaders = true;
            continue;
          }
          if (l.startsWith("Author:")) {
            author = l.slice(7).replace(/<[^>]*>/g, "").trim();
          } else if (l.startsWith("Date:")) {
            date = compactGitDate(l.slice(5));
          }
        } else {
          if (!subject && trimmed) {
            subject = trimmed;
          } else if (/\d+\s+files?\s+changed/i.test(trimmed)) {
            statSummary = trimmed;
          }
        }
      }
      const metaParts = [date, author].filter(Boolean).join(", ");
      const meta = metaParts ? ` (${metaParts})` : "";
      const stat = statSummary ? ` | ${statSummary}` : "";
      out.push(`${shortHash}${meta} ${refs}${subject || "(no message)"}${stat}`);
    }
    if (total > maxCommits) {
      out.push(`... (+${total - maxCommits} more commits omitted)`);
    }
    return { text: out.join("\n"), compacted: true };
  }

  const nonEmpty = lines.filter((l) => l.trim().length > 0);
  const onelineMatches = nonEmpty.filter((l) => /^[0-9a-f]{7,40}\s+/.test(l));
  if (lines.length > 35 && nonEmpty.length > 0 && onelineMatches.length / nonEmpty.length >= 0.7) {
    const headKeep = 25;
    const tailKeep = 5;
    const omitted = Math.max(0, nonEmpty.length - headKeep - tailKeep);
    if (omitted > 0) {
      const out = [
        ...nonEmpty.slice(0, headKeep),
        `... [${omitted} more commits omitted] ...`,
        ...nonEmpty.slice(nonEmpty.length - tailKeep),
      ];
      return { text: out.join("\n"), compacted: true };
    }
  }

  return null;
}

const LOCK_OR_MIN_RE = /^(?:.*\/)?(?:package-lock\.json|yarn\.lock|pnpm-lock\.yaml|Cargo\.lock)$|\.min\.(?:js|css)$/i;

function compactGitDiff(stdout) {
  const lines = stdout.split("\n");
  if ((lines.length <= 60 && stdout.length <= 4000) || !/^diff --git /m.test(stdout)) {
    return null;
  }

  const sections = [];
  let prelude = [];
  let cur = null;
  for (const line of lines) {
    if (line.startsWith("diff --git ")) {
      if (cur) sections.push(cur);
      const m = line.match(/^diff --git a\/(.+?) b\/(.+)$/);
      cur = { header: line, file: m ? m[2] : line.slice(11), lines: [] };
    } else if (cur) {
      cur.lines.push(line);
    } else {
      prelude.push(line);
    }
  }
  if (cur) sections.push(cur);

  const out = [...prelude];
  const maxFullFiles = 25;
  const maxOutLines = 1200;
  let overflowFiles = 0;

  for (let sIdx = 0; sIdx < sections.length; sIdx++) {
    const sec = sections[sIdx];
    let adds = 0;
    let dels = 0;
    for (const l of sec.lines) {
      if (l.startsWith("+") && !l.startsWith("+++")) adds++;
      else if (l.startsWith("-") && !l.startsWith("---")) dels++;
    }
    if (LOCK_OR_MIN_RE.test(sec.file)) {
      out.push(sec.header);
      out.push(`[lockfile/minified diff omitted: +${adds} -${dels} lines]`);
      continue;
    }
    if (sIdx >= maxFullFiles || out.length >= maxOutLines) {
      out.push(`${sec.file} (+${adds} -${dels}) [summary]`);
      overflowFiles++;
      continue;
    }
    out.push(sec.header);
    let inHunk = false;
    let ctxBuf = [];
    let lastWasChange = false;
    const flushCtx = (nextIsChange) => {
      if (ctxBuf.length === 0) return;
      if (!lastWasChange && !nextIsChange) {
        if (ctxBuf.length > 1) {
          out.push("...");
        } else {
          out.push(ctxBuf[0]);
        }
      } else if (lastWasChange && nextIsChange) {
        if (ctxBuf.length <= 2) {
          out.push(...ctxBuf);
        } else {
          out.push(ctxBuf[0]);
          out.push("...");
          out.push(ctxBuf[ctxBuf.length - 1]);
        }
      } else if (lastWasChange) {
        out.push(ctxBuf[0]);
        if (ctxBuf.length > 1) out.push("...");
      } else {
        if (ctxBuf.length > 1) out.push("...");
        out.push(ctxBuf[ctxBuf.length - 1]);
      }
      ctxBuf = [];
    };

    for (const l of sec.lines) {
      if (!inHunk) {
        if (/^index [0-9a-f]+\.\.[0-9a-f]+/i.test(l)) continue;
        if (l.startsWith("@@ ")) {
          inHunk = true;
          lastWasChange = false;
        }
        out.push(l);
        continue;
      }
      if (l.startsWith("@@ ")) {
        flushCtx(false);
        lastWasChange = false;
        out.push(l);
      } else if (l.startsWith("+") || l.startsWith("-") || l.startsWith("\\")) {
        flushCtx(true);
        out.push(l);
        lastWasChange = true;
      } else if (l.startsWith(" ")) {
        ctxBuf.push(l);
      } else {
        flushCtx(false);
        out.push(l);
        lastWasChange = false;
      }
    }
    flushCtx(false);
  }
  if (overflowFiles > 0) {
    out.push(`... (${overflowFiles} files summarized)`);
  }

  const text = out.join("\n");
  return text.length < stdout.length ? { text, compacted: true } : { text: stdout, compacted: false };
}

const GIT_PROGRESS_RE =
  /^\s*(?:Enumerating objects:|Counting objects:|Compressing objects:|Writing objects:|Receiving objects:|Resolving deltas:|Updating files:|Unpacking objects:)/i;

function compactGitOther(stdout) {
  const lines = stdout.split("\n");
  const out = [];
  let progressCount = 0;
  let totalProgress = 0;
  const smallProgress = [];

  const flushProgress = () => {
    if (progressCount >= 3) {
      out.push(`[git: ${progressCount} progress lines omitted]`);
    } else if (progressCount > 0) {
      out.push(...smallProgress);
    }
    progressCount = 0;
    smallProgress.length = 0;
  };

  for (const line of lines) {
    if (!isErrorLine(line) && GIT_PROGRESS_RE.test(line)) {
      progressCount++;
      totalProgress++;
      if (smallProgress.length < 3) smallProgress.push(line);
      continue;
    }
    if (progressCount > 0) flushProgress();
    out.push(line);
  }
  if (progressCount > 0) flushProgress();

  const text = out.join("\n");
  const compacted = totalProgress >= 3 && text.length < stdout.length;
  return { text: compacted ? text : stdout, compacted };
}

const JS_TEST_SUMMARY_RE =
  /^\s*(?:(?:#|ℹ)\s*(?:tests|suites|pass|fail|cancelled|skipped|todo|duration_ms)\b|Test Files\b|Tests\s+\d+|Test Suites:|Snapshots:|Time:|Duration\b|Start at\b|ALL\b.*\bPASSED\b)/i;
const JS_TEST_BANNER_RE = /^\s*(?:RUN\s+v[\d.]+|TAP version \d+|>\s+\S+@\S+\s+test\b)/;
const JS_TEST_PASS_RE =
  /^\s*(?:ok\s+\d+\b|[✓✔√](?:\s|$)|PASS(?:\s|$)|\[PASS\]|test\s+.*\.\.\.\s*ok\s*$)/;
const JS_TEST_FAIL_START_RE = /^\s*(?:not ok\b|FAIL(?:ED)?(?:\s|$|:)|[✖✗×]\s|●\s)/;
const JS_TEST_HEADER_RE = /^\s*(?:#\s*Subtest:|▶\s)/;

function compactJsTest(text) {
  const lines = text.split("\n");
  const out = [];
  let inFailure = false;
  let failLines = 0;
  let inYaml = false;
  let passRun = 0;
  let totalFolded = 0;
  const smallRun = [];
  let pendingHeader = null;

  const flushRun = () => {
    if (passRun >= MIN_PASS_RUN_TO_FOLD) {
      out.push(`... [${passRun} passing/noise lines omitted] ...`);
      totalFolded += passRun;
    } else if (passRun > 0) {
      out.push(...smallRun);
    }
    passRun = 0;
    smallRun.length = 0;
    pendingHeader = null;
  };

  for (const line of lines) {
    if (JS_TEST_SUMMARY_RE.test(line)) {
      if (passRun > 0) flushRun();
      inFailure = false;
      inYaml = false;
      failLines = 0;
      out.push(line);
      continue;
    }

    if (inYaml) {
      out.push(line);
      if (/^\s*\.\.\.\s*$/.test(line)) {
        inYaml = false;
      }
      continue;
    }

    const startsFail = !isZeroErrorSummary(line) && (JS_TEST_FAIL_START_RE.test(line) || isErrorLine(line));
    if (startsFail) {
      const savedHeader = pendingHeader;
      pendingHeader = null;
      if (passRun >= MIN_PASS_RUN_TO_FOLD) {
        out.push(`... [${passRun} passing/noise lines omitted] ...`);
        totalFolded += passRun;
      } else if (passRun > 0) {
        out.push(...smallRun);
      }
      passRun = 0;
      smallRun.length = 0;
      if (savedHeader && out[out.length - 1] !== savedHeader) {
        out.push(savedHeader);
      }
      out.push(line);
      inFailure = true;
      failLines = 1;
      continue;
    }

    if (inFailure) {
      if (/^\s*---\s*$/.test(line)) {
        inYaml = true;
        out.push(line);
        continue;
      }
      if (JS_TEST_PASS_RE.test(line) && failLines >= 2) {
        inFailure = false;
        failLines = 0;
        passRun = 1;
        smallRun.length = 0;
        smallRun.push(line);
        continue;
      }
      if (failLines < 60 && (isErrorContextLine(line) || /^\s*(?:[-+]\s|Expected|Received|actual|expected|code:|operator:|message:|stack:)/i.test(line) || line.trim().length === 0 || line.startsWith("  "))) {
        out.push(line);
        failLines++;
        continue;
      }
      inFailure = false;
      failLines = 0;
    }

    if (JS_TEST_HEADER_RE.test(line)) {
      pendingHeader = line;
      passRun++;
      if (smallRun.length < MIN_PASS_RUN_TO_FOLD) smallRun.push(line);
      continue;
    }

    if (JS_TEST_PASS_RE.test(line) || JS_TEST_BANNER_RE.test(line)) {
      if (JS_TEST_PASS_RE.test(line)) pendingHeader = null;
      passRun++;
      if (smallRun.length < MIN_PASS_RUN_TO_FOLD) smallRun.push(line);
      continue;
    }

    if (passRun > 0) flushRun();
    out.push(line);
  }

  if (passRun > 0) flushRun();

  const result = out.join("\n");
  if (totalFolded === 0) return { text, compacted: false };
  return { text: result, compacted: true };
}

const NPM_NOISE_RE =
  /^\s*(?:npm\s+(?:http\s+fetch|timing|verb|sill|info\s+ok)|idealTree|reify:|Progress:\s+resolved|[⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏]|\[=*\s*\])/i;

function compactNpmInstall(text) {
  const lines = text.split("\n");
  const out = [];
  let noiseCount = 0;
  let warnCount = 0;
  let omittedWarns = 0;

  for (const line of lines) {
    if (isErrorLine(line)) {
      out.push(line);
      continue;
    }
    if (NPM_NOISE_RE.test(line)) {
      noiseCount++;
      continue;
    }
    if (/^\s*npm\s+warn\b/i.test(line)) {
      warnCount++;
      if (warnCount <= 10) {
        out.push(line);
      } else {
        omittedWarns++;
      }
      continue;
    }
    out.push(line);
  }

  if (noiseCount === 0 && omittedWarns === 0) {
    return { text, compacted: false };
  }
  const prefix = [];
  if (noiseCount >= 3) prefix.push(`[npm: ${noiseCount} progress/noise lines omitted]`);
  if (omittedWarns > 0) out.push(`... (+${omittedWarns} more npm warn lines omitted)`);
  if (noiseCount < 3 && omittedWarns === 0) {
    return { text, compacted: false };
  }
  return { text: [...prefix, ...out].join("\n"), compacted: true };
}

const TSC_PAREN_RE = /^(.+?)\((\d+),(\d+)\):\s+(error|warning)\s+(TS\d+):\s*(.*)$/;
const TSC_COLON_RE = /^(.+?):(\d+):(\d+)\s+-\s+(error|warning)\s+(TS\d+):\s*(.*)$/;

function compactTsc(text) {
  const lines = text.split("\n");
  const byFile = new Map();
  const codeCounts = new Map();
  const globals = [];
  let errorCount = 0;
  let warnCount = 0;
  let totalDiags = 0;
  let skipFrame = false;

  for (const line of lines) {
    const m = line.match(TSC_PAREN_RE) || line.match(TSC_COLON_RE);
    if (m) {
      const [, file, ln, col, sev, code, msg] = m;
      totalDiags++;
      if (sev === "error") errorCount++;
      else warnCount++;
      codeCounts.set(code, (codeCounts.get(code) || 0) + 1);
      if (!byFile.has(file)) byFile.set(file, []);
      byFile.get(file).push(`${ln}:${col} ${sev} ${code}: ${msg}`);
      skipFrame = true;
      continue;
    }
    if (skipFrame && (/^\s*\d+\s/.test(line) || /^\s*[~^]+\s*$/.test(line) || /^\s*$/.test(line))) {
      continue;
    }
    skipFrame = false;
    if (line.trim()) globals.push(line);
  }

  if (totalDiags < 5 && lines.length <= 25) {
    return { text, compacted: false };
  }
  if (totalDiags === 0) return null;

  const topCodes = [...codeCounts.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, 6)
    .map(([c, n]) => `${c}: ${n}`)
    .join(", ");
  const out = [
    `tsc: ${errorCount} errors${warnCount ? `, ${warnCount} warnings` : ""} across ${byFile.size} files${topCodes ? ` (${topCodes})` : ""}`,
  ];
  let fileIdx = 0;
  for (const [file, items] of byFile.entries()) {
    if (fileIdx >= 20) {
      out.push(`... (+${byFile.size - 20} more files omitted)`);
      break;
    }
    out.push(`${file} (${items.length}):`);
    const show = Math.min(items.length, 8);
    for (let i = 0; i < show; i++) out.push(`  ${items[i]}`);
    if (items.length > show) out.push(`  ... (+${items.length - show} more)`);
    fileIdx++;
  }
  for (const g of globals) out.push(g);
  return { text: out.join("\n"), compacted: true };
}

const ESLINT_ITEM_RE = /^\s+(\d+):(\d+)\s+(error|warning)\s+(.+?)(?:\s{2,}([\w@/-]+))?\s*$/;
const ESLINT_COMPACT_RE = /^(.+?):\s+line\s+(\d+),\s+col\s+(\d+),\s+(Error|Warning)\s+-\s+(.+?)(?:\s+\(([\w@/-]+)\))?\s*$/;

function compactEslint(text) {
  const lines = text.split("\n");
  const byFile = new Map();
  const ruleCounts = new Map();
  const warnRuleCounts = new Map();
  const tailLines = [];
  let errorCount = 0;
  let warnCount = 0;
  let totalFindings = 0;
  let currentFile = "";

  for (const line of lines) {
    const cm = line.match(ESLINT_COMPACT_RE);
    if (cm) {
      const [, file, ln, col, rawSev, msg, rule] = cm;
      const sev = rawSev.toLowerCase();
      totalFindings++;
      if (sev === "error") errorCount++;
      else {
        warnCount++;
        const rk = rule || "(no-rule)";
        warnRuleCounts.set(rk, (warnRuleCounts.get(rk) || 0) + 1);
      }
      if (rule) ruleCounts.set(rule, (ruleCounts.get(rule) || 0) + 1);
      if (!byFile.has(file)) byFile.set(file, []);
      byFile.get(file).push({ sev, text: `${ln}:${col} ${sev} ${msg}${rule ? ` [${rule}]` : ""}` });
      continue;
    }

    const im = line.match(ESLINT_ITEM_RE);
    if (im && currentFile) {
      const [, ln, col, sev, msg, rule] = im;
      totalFindings++;
      if (sev === "error") errorCount++;
      else {
        warnCount++;
        const rk = rule || "(no-rule)";
        warnRuleCounts.set(rk, (warnRuleCounts.get(rk) || 0) + 1);
      }
      if (rule) ruleCounts.set(rule, (ruleCounts.get(rule) || 0) + 1);
      if (!byFile.has(currentFile)) byFile.set(currentFile, []);
      byFile.get(currentFile).push({ sev, text: `${ln}:${col} ${sev} ${msg}${rule ? ` [${rule}]` : ""}` });
      continue;
    }

    const trimmed = line.trim();
    if (!trimmed) continue;
    if (/^[✖×]\s+\d+\s+problems?/i.test(trimmed) || /^\s*\d+\s+errors?\s+and\s+\d+\s+warnings?/i.test(trimmed) || isErrorLine(trimmed)) {
      currentFile = "";
      tailLines.push(trimmed);
      continue;
    }
    if (!/^\s/.test(line) && /[./\\]/.test(trimmed) && !trimmed.startsWith("Warning:")) {
      currentFile = trimmed;
      continue;
    }
    tailLines.push(line);
  }

  if (totalFindings < 5 && lines.length <= 25) {
    return { text, compacted: false };
  }
  if (totalFindings === 0) return null;

  const topRules = [...ruleCounts.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, 6)
    .map(([r, n]) => `${r}: ${n}`)
    .join(", ");
  const out = [
    `eslint: ${errorCount} errors, ${warnCount} warnings across ${byFile.size} files${topRules ? ` (${topRules})` : ""}`,
  ];
  const condenseWarnings = warnCount > 15;
  let fileIdx = 0;
  for (const [file, items] of byFile.entries()) {
    const selected = condenseWarnings ? items.filter((it) => it.sev === "error") : items;
    if (selected.length === 0) continue;
    if (fileIdx >= 20) {
      out.push(`... (+${byFile.size - 20} more files omitted)`);
      break;
    }
    out.push(`${file} (${selected.length}${condenseWarnings && selected.length < items.length ? ` errors of ${items.length}` : ""}):`);
    const show = Math.min(selected.length, 10);
    for (let i = 0; i < show; i++) out.push(`  ${selected[i].text}`);
    if (selected.length > show) out.push(`  ... (+${selected.length - show} more)`);
    fileIdx++;
  }
  if (condenseWarnings) {
    const topWarn = [...warnRuleCounts.entries()]
      .sort((a, b) => b[1] - a[1])
      .slice(0, 6)
      .map(([r, n]) => `${r}: ${n}`)
      .join(", ");
    out.push(`[warnings condensed: ${warnCount} warnings (${topWarn})]`);
  }
  for (const t of tailLines) out.push(t);
  return { text: out.join("\n"), compacted: true };
}

function compactPytest(text) {
  const lines = text.split("\n");
  const out = [];
  let section = "body";
  let foldedCount = 0;
  let metaFolded = 0;
  let warningsBuf = [];

  const flushWarnings = () => {
    if (warningsBuf.length > 5) {
      out.push(...warningsBuf.slice(0, 3));
      out.push(`... (+${warningsBuf.length - 4} more warning lines omitted)`);
      out.push(warningsBuf[warningsBuf.length - 1]);
      foldedCount += warningsBuf.length - 4;
    } else {
      out.push(...warningsBuf);
    }
    warningsBuf = [];
  };

  for (const line of lines) {
    if (/^=+\s*(?:FAILURES|ERRORS|short test summary info)\s*=+/i.test(line)) {
      if (section === "warnings") flushWarnings();
      section = "preserve";
      out.push(line);
      continue;
    }
    if (/^=+\s*warnings summary\s*=+/i.test(line)) {
      if (section === "warnings") flushWarnings();
      section = "warnings";
      out.push(line);
      continue;
    }
    if (/^=+\s+.*\s+=+$/.test(line)) {
      if (section === "warnings") flushWarnings();
      section = "body";
      out.push(line);
      continue;
    }

    if (section === "preserve") {
      out.push(line);
      continue;
    }
    if (section === "warnings") {
      warningsBuf.push(line);
      continue;
    }

    if (/^(?:platform\s+|rootdir:|configfile:|plugins:|cachedir:|collecting\s+)/i.test(line)) {
      metaFolded++;
      foldedCount++;
      continue;
    }
    if (/::.*\s+(?:PASSED|SKIPPED|XFAIL)(?:\s+\[\s*\d+%\])?\s*$/.test(line)) {
      foldedCount++;
      continue;
    }
    if (/^\S+\.py\s+\.+(?:\s+\[\s*\d+%\])?\s*$/.test(line) || /^\.{10,}(?:\s+\[\s*\d+%\])?\s*$/.test(line)) {
      foldedCount++;
      continue;
    }
    out.push(line);
  }
  if (section === "warnings") flushWarnings();

  if (foldedCount === 0) return { text, compacted: false };
  if (metaFolded > 0) {
    out.unshift(`[pytest: ${foldedCount} passing/metadata lines omitted]`);
  } else {
    const insertAt = Math.min(1, out.length);
    out.splice(insertAt, 0, `[pytest: ${foldedCount} passing lines omitted]`);
  }
  return { text: out.join("\n"), compacted: true };
}

const CARGO_BUILD_PROGRESS_RE =
  /^\s*(?:Compiling|Downloading|Downloaded|Fetching|Updating|Checking|Fresh|Locking|Documenting)\s+/;

function compactCargo(text) {
  const lines = text.split("\n");
  const hasErrors = lines.some((l) => /^\s*error(?:\[E\d+\]|:)/i.test(l) || /^test\s+.*\.\.\.\s*FAILED\b/.test(l));
  const warnLimit = hasErrors ? 15 : 30;

  let buildCount = 0;
  let okCount = 0;
  let ignoredCount = 0;
  let warnBlocks = 0;
  let omittedWarns = 0;
  let inError = false;
  let inFailures = false;
  let inWarning = false;
  let skippingWarning = false;

  const out = [];
  const smallBuild = [];
  const smallTest = [];

  const flushBuild = () => {
    if (buildCount >= 3) {
      out.push(`[cargo: ${buildCount} build/compile progress lines omitted]`);
    } else if (buildCount > 0) {
      out.push(...smallBuild);
    }
    buildCount = 0;
    smallBuild.length = 0;
  };
  const flushTests = () => {
    const total = okCount + ignoredCount;
    if (total >= 3) {
      const parts = [];
      if (okCount > 0) parts.push(`${okCount} ok`);
      if (ignoredCount > 0) parts.push(`${ignoredCount} ignored`);
      out.push(`[cargo: ${parts.join(", ")} test lines omitted]`);
    } else if (total > 0) {
      out.push(...smallTest);
    }
    okCount = 0;
    ignoredCount = 0;
    smallTest.length = 0;
  };

  let totalBuild = 0;
  let totalOkIgnored = 0;

  for (const line of lines) {
    if (/^failures:\s*$/.test(line)) {
      flushBuild();
      flushTests();
      inWarning = false;
      skippingWarning = false;
      inError = false;
      inFailures = true;
      out.push(line);
      continue;
    }
    if (/^test result:/.test(line)) {
      flushBuild();
      flushTests();
      inFailures = false;
      inError = false;
      inWarning = false;
      skippingWarning = false;
      out.push(line);
      continue;
    }
    if (inFailures) {
      out.push(line);
      continue;
    }
    if (/^\s*error(?:\[E\d+\]|:)/i.test(line)) {
      flushBuild();
      flushTests();
      inWarning = false;
      skippingWarning = false;
      inError = true;
      out.push(line);
      continue;
    }
    if (/^\s*warning(?:\[[^\]]+\]|:)/i.test(line)) {
      flushBuild();
      flushTests();
      inError = false;
      warnBlocks++;
      if (warnBlocks > warnLimit && warnBlocks > 10) {
        inWarning = true;
        skippingWarning = true;
        omittedWarns++;
        continue;
      }
      inWarning = true;
      skippingWarning = false;
      out.push(line);
      continue;
    }
    if (inError) {
      if (line.trim() === "") {
        out.push(line);
        inError = false;
      } else {
        out.push(line);
      }
      continue;
    }
    if (inWarning) {
      if (line.trim() === "") {
        if (!skippingWarning) out.push(line);
        inWarning = false;
        skippingWarning = false;
      } else if (!skippingWarning) {
        out.push(line);
      }
      continue;
    }
    if (/^test\s+.*\.\.\.\s*FAILED\b/.test(line)) {
      flushBuild();
      flushTests();
      out.push(line);
      continue;
    }
    const tm = line.match(/^test\s+.*\.\.\.\s*(ok|ignored)\s*$/);
    if (tm) {
      flushBuild();
      if (tm[1] === "ok") okCount++;
      else ignoredCount++;
      totalOkIgnored++;
      if (smallTest.length < 3) smallTest.push(line);
      continue;
    }
    if (CARGO_BUILD_PROGRESS_RE.test(line)) {
      flushTests();
      buildCount++;
      totalBuild++;
      if (smallBuild.length < 3) smallBuild.push(line);
      continue;
    }
    flushBuild();
    flushTests();
    out.push(line);
  }
  flushBuild();
  flushTests();
  if (omittedWarns > 0) {
    out.push(`[cargo: +${omittedWarns} more warnings omitted]`);
  }

  const compacted = totalBuild >= 3 || totalOkIgnored >= 3 || omittedWarns > 0;
  return { text: compacted ? out.join("\n") : text, compacted };
}

function dedupAndCollapseBlanks(text) {
  const lines = text.split("\n");
  const out = [];
  let changed = false;
  let blankRun = 0;

  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    if (line === "") {
      blankRun++;
      if (blankRun <= 1) {
        out.push(line);
      } else if (blankRun >= 3) {
        changed = true;
      }
      i++;
      continue;
    }
    if (blankRun === 2) {
      // Preserve single extra blank unless >= 3 consecutive blanks triggered collapse.
      out.push("");
    }
    blankRun = 0;

    let j = i + 1;
    while (j < lines.length && lines[j] === line) j++;
    const count = j - i;
    if (count >= 3) {
      out.push(`${line}  [×${count}]`);
      changed = true;
    } else {
      for (let k = i; k < j; k++) out.push(line);
    }
    i = j;
  }
  if (blankRun === 2) {
    out.push("");
  }
  return { text: out.join("\n"), changed };
}

function hasLongPassRun(lines) {
  let run = 0;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line !== "[stderr]" && !isErrorLine(line) && !isErrorContextLine(line) && isNoisyPassLine(line)) {
      run++;
      if (run >= MIN_PASS_RUN_TO_FOLD) return true;
    } else {
      run = 0;
    }
  }
  return false;
}

function foldGenericPassRuns(text, allowEvenShort) {
  const lines = text.split("\n");
  if (!allowEvenShort && text.length <= SHORT_TEXT_THRESHOLD && lines.length <= SHORT_LINE_THRESHOLD && !hasLongPassRun(lines)) {
    return { text, compacted: false };
  }

  const headKeep = Math.min(5, lines.length);
  const tailKeep = 20;
  const midStart = headKeep;
  const midEnd = Math.max(midStart, lines.length - tailKeep);

  const out = lines.slice(0, headKeep);
  let passRun = 0;
  let foldedAny = false;
  const pendingSmall = [];

  for (let i = midStart; i < midEnd; i++) {
    const line = lines[i];
    if (line !== "[stderr]" && !isErrorLine(line) && !isErrorContextLine(line) && isNoisyPassLine(line)) {
      passRun++;
      if (pendingSmall.length < 3) pendingSmall.push(line);
      continue;
    }
    if (passRun > 0) {
      if (passRun < MIN_PASS_RUN_TO_FOLD) {
        out.push(...pendingSmall);
      } else {
        out.push(`... [${passRun} passing/progress lines omitted] ...`);
        foldedAny = true;
      }
      passRun = 0;
      pendingSmall.length = 0;
    }
    out.push(line);
  }
  if (passRun > 0) {
    if (passRun < MIN_PASS_RUN_TO_FOLD) out.push(...pendingSmall);
    else {
      out.push(`... [${passRun} passing/progress lines omitted] ...`);
      foldedAny = true;
    }
  }
  out.push(...lines.slice(midEnd));
  return { text: out.join("\n"), compacted: foldedAny };
}

function sliceHeadTailSafe(text, budget) {
  const markerSample = `\n... [omitted ${text.length} chars] ...\n`;
  if (budget <= markerSample.length + 10) {
    return text.slice(0, clampSurrogateBoundary(text, Math.max(0, budget), false));
  }
  const usable = budget - markerSample.length;
  const headLen = clampSurrogateBoundary(text, Math.floor(usable * 0.35), false);
  const tailLen = Math.max(0, Math.floor(usable * 0.65));
  const tailStart = clampSurrogateBoundary(text, Math.max(headLen, text.length - tailLen), true);
  const omitted = Math.max(0, tailStart - headLen);
  return `${text.slice(0, headLen)}\n... [omitted ${omitted} chars] ...\n${text.slice(tailStart)}`;
}

function mergeRanges(ranges) {
  if (ranges.length <= 1) return ranges;
  ranges.sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  const out = [ranges[0].slice()];
  for (let i = 1; i < ranges.length; i++) {
    const cur = out[out.length - 1];
    if (ranges[i][0] <= cur[1]) {
      if (ranges[i][1] > cur[1]) cur[1] = ranges[i][1];
    } else {
      out.push(ranges[i].slice());
    }
  }
  return out;
}

function selectRepresentativeWindows(windows, maxCount) {
  if (windows.length <= maxCount) return windows;
  const selected = [];
  const step = (windows.length - 1) / (maxCount - 1);
  let last = -1;
  for (let i = 0; i < maxCount; i++) {
    const idx = Math.round(i * step);
    if (idx !== last && idx < windows.length) {
      selected.push(windows[idx]);
      last = idx;
    }
  }
  return selected;
}

function takeHeadLines(lines, budget) {
  const out = [];
  let chars = 0;
  let endIdx = 0;
  while (endIdx < lines.length) {
    const add = lines[endIdx].length + (out.length > 0 ? 1 : 0);
    if (out.length > 0 && chars + add > budget) break;
    if (out.length === 0 && lines[endIdx].length > budget) break;
    out.push(lines[endIdx]);
    chars += add;
    endIdx++;
  }
  return { lines: out, endIdx };
}

function takeTailLines(lines, minIdx, budget) {
  const rev = [];
  let chars = 0;
  let startIdx = lines.length;
  while (startIdx > minIdx) {
    const idx = startIdx - 1;
    const add = lines[idx].length + (rev.length > 0 ? 1 : 0);
    if (rev.length > 0 && chars + add > budget) break;
    if (rev.length === 0 && lines[idx].length > budget) break;
    rev.push(lines[idx]);
    chars += add;
    startIdx = idx;
  }
  return { lines: rev.reverse(), startIdx };
}

function enforceCharBudget(text, maxChars) {
  const trailerCost = COMPACTED_TRAILER.length + 1;
  const effectiveMax = maxChars >= COMPACTED_TRAILER.length + 40 ? maxChars - trailerCost : maxChars;
  if (text.length <= effectiveMax) {
    return { text, truncated: false, effectiveMax };
  }

  const lines = text.split("\n");
  if (lines.length <= 5) {
    return { text: sliceHeadTailSafe(text, effectiveMax), truncated: true, effectiveMax };
  }

  // Reserve space for head (~20%), middle error windows (~35%), and tail (~40%), leaving ~5% for markers.
  const headBudget = Math.floor(effectiveMax * 0.2);
  const midBudget = Math.floor(effectiveMax * 0.35);
  const tailBudget = Math.floor(effectiveMax * 0.4);

  const { lines: headLines, endIdx: headEndIdx } = takeHeadLines(lines, headBudget);
  const { lines: tailLines, startIdx: tailStartIdx } = takeTailLines(lines, headEndIdx, tailBudget);

  // Scan middle lines strictly between head and tail for error hits.
  const hitIndices = [];
  for (let i = headEndIdx; i < tailStartIdx; i++) {
    if (isErrorLine(lines[i])) hitIndices.push(i);
  }

  if (hitIndices.length === 0) {
    // No middle errors: expand head/tail to ~35% / ~60% at line boundaries.
    const { lines: h, endIdx: hi } = takeHeadLines(lines, Math.floor(effectiveMax * 0.35));
    const { lines: t } = takeTailLines(lines, hi, Math.floor(effectiveMax * 0.6));
    if (h.length === 0 && t.length === 0) {
      return { text: sliceHeadTailSafe(text, effectiveMax), truncated: true, effectiveMax };
    }
    const headStr = h.join("\n");
    const tailStr = t.join("\n");
    const omitted = Math.max(0, text.length - headStr.length - tailStr.length);
    let combined = `${headStr}\n... [omitted ${omitted} chars] ...\n${tailStr}`;
    if (combined.length > effectiveMax) {
      combined = sliceHeadTailSafe(text, effectiveMax);
    }
    return { text: combined, truncated: true, effectiveMax };
  }

  // Merge neighboring error windows [idx - 1, idx + 3) and pick representative windows.
  const rawWindows = hitIndices.map((idx) => [
    Math.max(headEndIdx, idx - 1),
    Math.min(tailStartIdx, idx + 3),
  ]);
  const merged = mergeRanges(rawWindows);
  const picked = selectRepresentativeWindows(merged, 8);

  const midChunks = [];
  let midUsed = 0;
  let preservedMidLines = 0;
  for (let w = 0; w < picked.length; w++) {
    const [ws, we] = picked[w];
    const remaining = midBudget - midUsed;
    if (remaining <= 20) break;
    const chunkLines = [];
    let chunkUsed = 0;
    for (let li = ws; li < we; li++) {
      let ln = lines[li];
      const lineCap = isErrorLine(lines[li])
        ? Math.min(512, remaining)
        : Math.min(200, remaining > 60 ? Math.floor(remaining / 3) : remaining);
      if (ln.length > lineCap) {
        const cap = Math.max(0, lineCap - 3);
        ln = `${ln.slice(0, clampSurrogateBoundary(ln, cap, false))}...`;
      }
      const add = ln.length + (chunkLines.length > 0 ? 1 : 0);
      if (chunkLines.length > 0 && chunkUsed + add > remaining) break;
      if (chunkLines.length === 0 && add > remaining) {
        if (isErrorLine(lines[li])) {
          const cap = Math.max(0, remaining - 3);
          chunkLines.push(`${lines[li].slice(0, clampSurrogateBoundary(lines[li], cap, false))}...`);
          chunkUsed = chunkLines[0].length;
        }
        break;
      }
      chunkLines.push(ln);
      chunkUsed += add;
    }
    if (chunkLines.length > 0) {
      const sepCost = midChunks.length > 0 ? "\n... [gap] ...\n".length : 0;
      if (midUsed + sepCost + chunkUsed <= midBudget || midChunks.length === 0) {
        midChunks.push(chunkLines.join("\n"));
        midUsed += sepCost + chunkUsed;
        preservedMidLines += chunkLines.length;
      }
    }
  }

  const headStr = headLines.join("\n");
  const midStr = midChunks.join("\n... [gap] ...\n");
  const tailStr = tailLines.join("\n");
  const keptChars = headStr.length + midStr.length + tailStr.length;
  const omitted = Math.max(0, text.length - keptChars);
  const topMarker = `... [omitted ${omitted} chars; preserved ${preservedMidLines} middle error/context lines] ...`;
  const parts = [];
  if (headStr) parts.push(headStr);
  parts.push(topMarker);
  if (midStr) parts.push(midStr);
  if (tailStr) parts.push("... [end of middle error excerpts] ...\n" + tailStr);
  let combined = parts.join("\n");
  if (combined.length > effectiveMax) {
    // Hard safety trim on head/tail only so middle error excerpts survive when possible.
    const excess = combined.length - effectiveMax;
    const minTail = Math.min(tailStr.length, Math.max(80, tailStr.length - excess));
    const trimmedTail = tailStr.slice(clampSurrogateBoundary(tailStr, Math.max(0, tailStr.length - minTail), true));
    const parts2 = [];
    if (headStr) parts2.push(headStr);
    parts2.push(topMarker);
    if (midStr) parts2.push(midStr);
    if (trimmedTail) parts2.push("... [end of middle error excerpts] ...\n" + trimmedTail);
    combined = parts2.join("\n");
    if (combined.length > effectiveMax) {
      combined = combined.slice(0, clampSurrogateBoundary(combined, Math.max(0, effectiveMax), false));
    }
  }
  return { text: combined, truncated: true, effectiveMax };
}

function runSemanticCompactor(family, text) {
  if (family === "git-status" || family === "git-log" || family === "git-diff" || family === "git-other") {
    const { stdout, stderr, hasStderr } = splitStderr(text);
    const fn =
      family === "git-status"
        ? compactGitStatus
        : family === "git-log"
          ? compactGitLog
          : family === "git-diff"
            ? compactGitDiff
            : compactGitOther;
    const res = stdout ? fn(stdout) : { text: "", compacted: false };
    const outStdout = res ? res.text : stdout;
    let compacted = Boolean(res?.compacted);
    if (!hasStderr) {
      return res ? { text: outStdout, compacted } : null;
    }
    const errDedup = dedupAndCollapseBlanks(stderr);
    const errFold = foldGenericPassRuns(errDedup.text, false);
    if (errDedup.changed || errFold.compacted) compacted = true;
    const joined = outStdout ? `${outStdout}\n[stderr]\n${errFold.text}` : `[stderr]\n${errFold.text}`;
    return { text: joined, compacted };
  }
  if (family === "js-test") return compactJsTest(text);
  if (family === "npm-install") return compactNpmInstall(text);
  if (family === "tsc") return compactTsc(text);
  if (family === "eslint") return compactEslint(text);
  if (family === "pytest") return compactPytest(text);
  if (family === "cargo") return compactCargo(text);
  return null;
}

export function compactCommandOutput(rawText, optionsOrMaxChars = DEFAULT_MAX_CHARS) {
  const opts =
    typeof optionsOrMaxChars === "number"
      ? { command: "", maxChars: optionsOrMaxChars }
      : optionsOrMaxChars && typeof optionsOrMaxChars === "object"
        ? optionsOrMaxChars
        : {};
  const maxChars =
    typeof opts.maxChars === "number" && Number.isFinite(opts.maxChars) && opts.maxChars > 0
      ? Math.floor(opts.maxChars)
      : DEFAULT_MAX_CHARS;
  const command = String(opts.command || "");

  const { text: clean, crCollapsed } = normalizeTextAndCr(rawText);
  if (!clean) return "";

  const family = detectCommandFamily(command);
  let working = clean;
  let semanticCompacted = false;

  if (family !== "generic") {
    const sem = runSemanticCompactor(family, working);
    if (sem && typeof sem.text === "string") {
      working = sem.text;
      semanticCompacted = Boolean(sem.compacted);
    }
  }

  const dedup = dedupAndCollapseBlanks(working);
  working = dedup.text;

  let compacted = semanticCompacted || crCollapsed || dedup.changed;

  const lines = working.split("\n");
  if (!compacted && working.length <= SHORT_TEXT_THRESHOLD && lines.length <= SHORT_LINE_THRESHOLD && !hasLongPassRun(lines)) {
    if (working.length <= maxChars) {
      return working;
    }
  }

  if (family === "generic" || (!semanticCompacted && hasLongPassRun(lines))) {
    const folded = foldGenericPassRuns(working, compacted);
    if (folded.compacted) {
      working = folded.text;
      compacted = true;
    }
  }

  if (compacted || working.length > maxChars) {
    const budgeted = enforceCharBudget(working, maxChars);
    working = budgeted.text;
    if (budgeted.truncated) {
      compacted = true;
    }
  }

  if (!compacted) {
    return clean;
  }
  if (working.endsWith(COMPACTED_TRAILER)) {
    return working;
  }
  return `${working}\n${COMPACTED_TRAILER}`;
}
