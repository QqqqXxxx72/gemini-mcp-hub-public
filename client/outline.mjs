// Zero-dependency source code outline extractor (1-based Lstart-Lend ranges).
// Supports JS/TS/JSX/TSX, Python, Rust, Go, Java, C/C++, and C#.

export const OUTLINE_SUPPORTED_EXTS = new Set([
  ".js",
  ".mjs",
  ".cjs",
  ".jsx",
  ".ts",
  ".tsx",
  ".py",
  ".rs",
  ".go",
  ".java",
  ".c",
  ".h",
  ".cpp",
  ".hpp",
  ".cs",
]);

const MAX_SIG_LEN = 140;

function normalizeSignature(raw) {
  const cleaned = String(raw || "")
    .replace(/\{[\s\S]*$/, "")
    .replace(/\s+/g, " ")
    .trim();
  if (cleaned.length <= MAX_SIG_LEN) return cleaned;
  return `${cleaned.slice(0, MAX_SIG_LEN - 3)}...`;
}

function maskBraceLanguage(sourceText, { allowBacktick = true, allowRegexLiteral = false } = {}) {
  const src = String(sourceText || "");
  const maskedLines = [];
  const lineStartDepth = [0];
  const openBraceCloseLine = new Map(); // "line:col" -> closeLine (1-based)
  const braceStack = [];

  let line = 1;
  let col = 0;
  let curLineChars = [];
  let state = "code"; // code | line_comment | block_comment | sq | dq | bt | regex
  let escaped = false;
  let regexCharClass = false;
  let lastSigChar = "";

  const pushChar = (ch) => {
    curLineChars.push(ch);
    col++;
  };

  for (let i = 0; i < src.length; i++) {
    const ch = src[i];
    const next = src[i + 1] || "";

    if (ch === "\r") continue;
    if (ch === "\n") {
      maskedLines.push(curLineChars.join(""));
      curLineChars = [];
      line++;
      col = 0;
      lineStartDepth.push(braceStack.length);
      if (state === "line_comment" || state === "regex") {
        state = "code";
        escaped = false;
        regexCharClass = false;
      }
      continue;
    }

    if (state === "line_comment") {
      pushChar(" ");
      continue;
    }

    if (state === "block_comment") {
      if (ch === "*" && next === "/") {
        pushChar(" ");
        pushChar(" ");
        i++;
        state = "code";
      } else {
        pushChar(" ");
      }
      continue;
    }

    if (state === "sq" || state === "dq" || state === "bt") {
      const quoteChar = state === "sq" ? "'" : state === "dq" ? '"' : "`";
      if (escaped) {
        escaped = false;
        pushChar(" ");
        continue;
      }
      if (ch === "\\") {
        escaped = true;
        pushChar(" ");
        continue;
      }
      if (ch === quoteChar) {
        state = "code";
        lastSigChar = quoteChar;
        pushChar(ch);
        continue;
      }
      pushChar(" ");
      continue;
    }

    if (state === "regex") {
      if (escaped) {
        escaped = false;
        pushChar(" ");
        continue;
      }
      if (ch === "\\") {
        escaped = true;
        pushChar(" ");
        continue;
      }
      if (ch === "[") {
        regexCharClass = true;
        pushChar(" ");
        continue;
      }
      if (ch === "]" && regexCharClass) {
        regexCharClass = false;
        pushChar(" ");
        continue;
      }
      if (ch === "/" && !regexCharClass) {
        state = "code";
        lastSigChar = "/";
        pushChar("/");
        continue;
      }
      pushChar(" ");
      continue;
    }

    // state === "code"
    if (ch === "/" && next === "/") {
      pushChar(" ");
      pushChar(" ");
      i++;
      state = "line_comment";
      continue;
    }
    if (ch === "/" && next === "*") {
      pushChar(" ");
      pushChar(" ");
      i++;
      state = "block_comment";
      continue;
    }
    if (ch === "'") {
      state = "sq";
      pushChar(ch);
      continue;
    }
    if (ch === '"') {
      state = "dq";
      pushChar(ch);
      continue;
    }
    if (allowBacktick && ch === "`") {
      state = "bt";
      pushChar(ch);
      continue;
    }
    if (
      allowRegexLiteral &&
      ch === "/" &&
      (lastSigChar === "" || "=([,:;!&|?{}\n+-*%^~".includes(lastSigChar))
    ) {
      state = "regex";
      regexCharClass = false;
      pushChar("/");
      continue;
    }

    if (ch === "{") {
      braceStack.push({ line, col, depth: braceStack.length });
    } else if (ch === "}") {
      const opened = braceStack.pop();
      if (opened) {
        openBraceCloseLine.set(`${opened.line}:${opened.col}`, line);
      }
    }

    if (!/\s/.test(ch)) {
      lastSigChar = ch;
    }
    pushChar(ch);
  }

  maskedLines.push(curLineChars.join(""));
  return { maskedLines, lineStartDepth, openBraceCloseLine };
}

function findBlockEndLine(maskedLines, lineStartDepth, openBraceCloseLine, startLineIdx, baseDepth) {
  const maxLookahead = Math.min(maskedLines.length, startLineIdx + 15);
  let depth = baseDepth;
  for (let i = startLineIdx; i < maxLookahead; i++) {
    const lineStr = maskedLines[i];
    for (let c = 0; c < lineStr.length; c++) {
      const ch = lineStr[c];
      if (ch === "{") {
        if (depth === baseDepth) {
          const closeLine = openBraceCloseLine.get(`${i + 1}:${c}`);
          return closeLine || i + 1;
        }
        depth++;
      } else if (ch === "}") {
        depth = Math.max(0, depth - 1);
      } else if (ch === ";" && depth === baseDepth && i >= startLineIdx) {
        return i + 1;
      }
    }
  }
  return startLineIdx + 1;
}

const JS_CONTROL_KEYWORDS = new Set(["if", "for", "while", "switch", "catch", "else", "return", "throw", "new", "await", "yield", "delete", "typeof", "void"]);

function extractJsTsOutline(sourceText) {
  const { maskedLines, lineStartDepth, openBraceCloseLine } = maskBraceLanguage(sourceText, {
    allowBacktick: true,
    allowRegexLiteral: true,
  });
  const entries = [];

  for (let i = 0; i < maskedLines.length; i++) {
    const trimmed = maskedLines[i].trim();
    if (!trimmed) continue;
    const depth = lineStartDepth[i];

    let matched = false;
    let indent = 0;

    if (depth === 0) {
      if (
        /^(?:export\s+(?:default\s+)?)?(?:declare\s+)?(?:async\s+)?function\b/.test(trimmed) ||
        /^(?:export\s+(?:default\s+)?)?(?:declare\s+)?(?:abstract\s+)?class\b/.test(trimmed) ||
        /^(?:export\s+)?(?:declare\s+)?interface\b/.test(trimmed) ||
        /^(?:export\s+)?(?:declare\s+)?type\s+[A-Za-z_$][A-Za-z0-9_$]*\b/.test(trimmed) ||
        /^(?:export\s+)?(?:declare\s+)?(?:const\s+)?enum\b/.test(trimmed) ||
        /^(?:export\s+)?(?:const|let|var)\s+[A-Za-z_$][A-Za-z0-9_$]*\s*=\s*(?:async\s+)?(?:function\b|\([^)]*\)\s*=>|[A-Za-z_$][A-Za-z0-9_$]*\s*=>)/.test(
          trimmed
        )
      ) {
        matched = true;
        indent = 0;
      }
    } else if (depth === 1) {
      const m = trimmed.match(
        /^(?:(?:public|private|protected|static|async|readonly|override|abstract)\s+)*(?:(?:get|set)\s+)?([A-Za-z_$#][A-Za-z0-9_$]*)\s*(?:<[^>]*>)?\s*\(/
      );
      if (m && !JS_CONTROL_KEYWORDS.has(m[1])) {
        matched = true;
        indent = 1;
      }
    }

    if (matched) {
      const endLine = findBlockEndLine(maskedLines, lineStartDepth, openBraceCloseLine, i, depth);
      entries.push({
        line: i + 1,
        endLine: Math.max(i + 1, endLine),
        signature: normalizeSignature(trimmed),
        indent,
      });
    }
  }
  return entries;
}

function extractRustOutline(sourceText) {
  const { maskedLines, lineStartDepth, openBraceCloseLine } = maskBraceLanguage(sourceText, {
    allowBacktick: false,
    allowRegexLiteral: false,
  });
  const entries = [];
  for (let i = 0; i < maskedLines.length; i++) {
    const trimmed = maskedLines[i].trim();
    if (!trimmed) continue;
    const depth = lineStartDepth[i];
    let matched = false;
    let indent = 0;

    if (depth === 0) {
      if (
        /^(?:pub(?:\s*\([^)]*\))?\s+)?(?:async\s+|unsafe\s+|const\s+|extern\s+(?:"[^"]*"\s+)?)?(?:fn|struct|enum|trait|mod|type)\b/.test(
          trimmed
        ) ||
        /^impl(?:<[^>]*>)?\b/.test(trimmed) ||
        /^macro_rules!\s+[A-Za-z_][A-Za-z0-9_]*/.test(trimmed)
      ) {
        matched = true;
        indent = 0;
      }
    } else if (depth === 1) {
      if (/^(?:pub(?:\s*\([^)]*\))?\s+)?(?:async\s+|unsafe\s+|const\s+)?(?:fn|type)\b/.test(trimmed)) {
        matched = true;
        indent = 1;
      }
    }

    if (matched) {
      const endLine = findBlockEndLine(maskedLines, lineStartDepth, openBraceCloseLine, i, depth);
      entries.push({
        line: i + 1,
        endLine: Math.max(i + 1, endLine),
        signature: normalizeSignature(trimmed),
        indent,
      });
    }
  }
  return entries;
}

function extractGoOutline(sourceText) {
  const { maskedLines, lineStartDepth, openBraceCloseLine } = maskBraceLanguage(sourceText, {
    allowBacktick: true,
    allowRegexLiteral: false,
  });
  const entries = [];
  for (let i = 0; i < maskedLines.length; i++) {
    const trimmed = maskedLines[i].trim();
    if (!trimmed || lineStartDepth[i] !== 0) continue;
    if (/^func\b/.test(trimmed) || /^type\s+[A-Za-z_][A-Za-z0-9_]*\b/.test(trimmed)) {
      const endLine = findBlockEndLine(maskedLines, lineStartDepth, openBraceCloseLine, i, 0);
      entries.push({
        line: i + 1,
        endLine: Math.max(i + 1, endLine),
        signature: normalizeSignature(trimmed),
        indent: 0,
      });
    }
  }
  return entries;
}

function extractCLikeOutline(sourceText) {
  const { maskedLines, lineStartDepth, openBraceCloseLine } = maskBraceLanguage(sourceText, {
    allowBacktick: false,
    allowRegexLiteral: false,
  });
  const entries = [];
  for (let i = 0; i < maskedLines.length; i++) {
    const trimmed = maskedLines[i].trim();
    if (!trimmed) continue;
    const depth = lineStartDepth[i];
    if (depth > 1) continue;
    const isTypeDecl = /^(?:(?:public|private|protected|internal|static|final|abstract|sealed|partial|export)\s+)*(?:class|struct|interface|enum|namespace)\s+[A-Za-z_][A-Za-z0-9_]*/.test(
      trimmed
    );
    const funcMatch = trimmed.match(
      /^(?:[A-Za-z_][A-Za-z0-9_<>[\]*&:\s]*\s+)?([A-Za-z_~][A-Za-z0-9_]*)\s*\([^;]*\)\s*(?:const|override|final|noexcept|throws\s+[A-Za-z0-9_.,\s]+)?\s*(?:\{|$)/
    );
    const isFuncDecl = funcMatch && !JS_CONTROL_KEYWORDS.has(funcMatch[1]);
    if (isTypeDecl || isFuncDecl) {
      const endLine = findBlockEndLine(maskedLines, lineStartDepth, openBraceCloseLine, i, depth);
      entries.push({
        line: i + 1,
        endLine: Math.max(i + 1, endLine),
        signature: normalizeSignature(trimmed),
        indent: depth,
      });
    }
  }
  return entries;
}

function extractPythonOutline(sourceText) {
  const lines = String(sourceText || "").split(/\r?\n/);
  const entries = [];
  const stack = [];
  let inTriple = null; // '"""' | "'''"
  let lastCodeLine = 0;

  for (let i = 0; i < lines.length; i++) {
    const lineNo = i + 1;
    const raw = lines[i];

    if (inTriple) {
      let idx = 0;
      while (idx < raw.length) {
        if (raw[idx] === "\\") {
          idx += 2;
          continue;
        }
        if (raw.startsWith(inTriple, idx)) {
          inTriple = null;
          break;
        }
        idx++;
      }
      continue;
    }

    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;

    // Detect opening triple-quoted string on non-def/class lines or docstring starts
    const tripleIdxDq = trimmed.indexOf('"""');
    const tripleIdxSq = trimmed.indexOf("'''");
    const firstTriple =
      tripleIdxDq >= 0 && (tripleIdxSq < 0 || tripleIdxDq < tripleIdxSq)
        ? '"""'
        : tripleIdxSq >= 0
          ? "'''"
          : null;
    if (firstTriple) {
      const pos = trimmed.indexOf(firstTriple);
      const after = trimmed.slice(pos + 3);
      if (!after.includes(firstTriple)) {
        inTriple = firstTriple;
        continue;
      }
    }

    const indentSpaces = raw.match(/^\s*/)[0].replace(/\t/g, "    ").length;
    while (stack.length > 0 && indentSpaces <= stack[stack.length - 1].indentSpaces) {
      const top = stack.pop();
      top.entry.endLine = Math.max(top.entry.line, lastCodeLine);
    }

    lastCodeLine = lineNo;
    if (/^(?:async\s+def|def|class)\s+[A-Za-z_][A-Za-z0-9_]*/.test(trimmed)) {
      const entry = {
        line: lineNo,
        endLine: lineNo,
        signature: normalizeSignature(trimmed.replace(/:\s*(?:#.*)?$/, "")),
        indent: stack.length > 0 ? 1 : 0,
      };
      entries.push(entry);
      stack.push({ indentSpaces, entry });
    }
  }

  while (stack.length > 0) {
    const top = stack.pop();
    top.entry.endLine = Math.max(top.entry.line, lastCodeLine);
  }
  return entries;
}

export function extractCodeOutline(sourceText, ext) {
  const e = String(ext || "").toLowerCase();
  if (e === ".js" || e === ".mjs" || e === ".cjs" || e === ".jsx" || e === ".ts" || e === ".tsx") {
    return extractJsTsOutline(sourceText);
  }
  if (e === ".py") {
    return extractPythonOutline(sourceText);
  }
  if (e === ".rs") {
    return extractRustOutline(sourceText);
  }
  if (e === ".go") {
    return extractGoOutline(sourceText);
  }
  if (e === ".java" || e === ".c" || e === ".h" || e === ".cpp" || e === ".hpp" || e === ".cs") {
    return extractCLikeOutline(sourceText);
  }
  return [];
}

export function formatOutlineEntries(relLabel, totalLines, entries) {
  const head = `${relLabel} (${totalLines} lines):`;
  if (!entries || entries.length === 0) {
    return `${head}\n  (no declarations found)`;
  }
  const lines = entries.map((ent) => {
    const pad = "  ".repeat(Math.min(ent.indent || 0, 3) + 1);
    const range = ent.endLine > ent.line ? `L${ent.line}-L${ent.endLine}` : `L${ent.line}`;
    return `${pad}${range} ${ent.signature}`;
  });
  return `${head}\n${lines.join("\n")}`;
}
