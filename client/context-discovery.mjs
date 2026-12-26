// Local AGENTS.md / GUIDE.md and Skills metadata discovery for MCP initialize.instructions.
// Strictly skips sensitive files, enforces per-file and total character caps, and redacts secrets.

import crypto from "node:crypto";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { redactSensitiveText } from "../shared/sensitive.mjs";
import { getEffectiveRealRoots, isRealPathInsideRoots, isSensitivePath } from "./sandbox.mjs";

const MAX_READ_BYTES = 64 * 1024;
const MAX_SKILL_READ_BYTES = 8 * 1024;
const MAX_SKILL_DESC_CHARS = 100;
const CONTEXT_FILENAMES = new Set(["agents.md", "guide.md", "skill.md"]);
const CJK_CHAR_OR_PUNCT_RE = /[\u3000-\u303F\u3400-\u9FFF\uF900-\uFAFF\uFF00-\uFFEF]/;

export function isContextRelevantPath(rawPath) {
  const s = String(rawPath || "").trim();
  if (!s) return false;
  return CONTEXT_FILENAMES.has(path.basename(s).toLowerCase());
}

function smartJoinYamlLines(lines) {
  let acc = "";
  for (const rawLine of lines) {
    const part = String(rawLine || "").trim();
    if (!part) continue;
    if (!acc) {
      acc = part;
      continue;
    }
    const prev = acc[acc.length - 1];
    const next = part[0];
    const noSpace = CJK_CHAR_OR_PUNCT_RE.test(prev) && CJK_CHAR_OR_PUNCT_RE.test(next);
    acc += noSpace ? part : ` ${part}`;
  }
  return acc.replace(/[ \t]+/g, " ").trim();
}

function unescapeDoubleQuotedYaml(inner) {
  return String(inner || "")
    .replace(/\\([\\/"nrt])/g, (_m, ch) => {
      if (ch === "n" || ch === "r" || ch === "t") return " ";
      return ch;
    })
    .replace(/[ \t]+/g, " ")
    .trim();
}

function cleanScalar(raw) {
  const s = String(raw || "").trim();
  if (s.length >= 2 && ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'")))) {
    return s.slice(1, -1).trim();
  }
  return s;
}

function parseYamlField(lines, fieldName) {
  const rx = new RegExp(`^${fieldName}:[ \\t]*(.*)$`);
  for (let i = 0; i < lines.length; i++) {
    const m = lines[i].match(rx);
    if (!m) continue;
    const inline = m[1].trim();

    if (!inline || /^([>|])(?:[+-]|\d+[+-]?|[+-]\d+)?(?:[ \t]+#.*)?$/.test(inline)) {
      const block = [];
      for (let j = i + 1; j < lines.length; j++) {
        const next = lines[j];
        if (!next.trim()) continue;
        if (/^[ \t]+/.test(next)) block.push(next);
        else break;
      }
      return cleanScalar(smartJoinYamlLines(block));
    }

    if (inline.startsWith('"')) {
      const findClose = (str) => {
        for (let k = 0; k < str.length; k++) {
          if (str[k] === "\\") {
            k++;
            continue;
          }
          if (str[k] === '"') return k;
        }
        return -1;
      };
      const firstBody = inline.slice(1);
      const closeIdx = findClose(firstBody);
      if (closeIdx >= 0) return unescapeDoubleQuotedYaml(firstBody.slice(0, closeIdx));
      const parts = [firstBody];
      for (let j = i + 1; j < lines.length; j++) {
        const nextTrim = lines[j].trim();
        const idx = findClose(nextTrim);
        if (idx >= 0) {
          parts.push(nextTrim.slice(0, idx));
          break;
        }
        parts.push(nextTrim);
      }
      return unescapeDoubleQuotedYaml(smartJoinYamlLines(parts));
    }

    if (inline.startsWith("'")) {
      const findClose = (str) => {
        for (let k = 0; k < str.length; k++) {
          if (str[k] === "'") {
            if (str[k + 1] === "'") {
              k++;
              continue;
            }
            return k;
          }
        }
        return -1;
      };
      const firstBody = inline.slice(1);
      const closeIdx = findClose(firstBody);
      if (closeIdx >= 0) {
        return firstBody.slice(0, closeIdx).replace(/''/g, "'").replace(/[ \t]+/g, " ").trim();
      }
      const parts = [firstBody];
      for (let j = i + 1; j < lines.length; j++) {
        const nextTrim = lines[j].trim();
        const idx = findClose(nextTrim);
        if (idx >= 0) {
          parts.push(nextTrim.slice(0, idx));
          break;
        }
        parts.push(nextTrim);
      }
      return smartJoinYamlLines(parts).replace(/''/g, "'").trim();
    }

    const plain = [inline];
    for (let j = i + 1; j < lines.length; j++) {
      const next = lines[j];
      if (!next.trim()) break;
      if (/^[ \t]+\S/.test(next)) plain.push(next);
      else break;
    }
    return cleanScalar(smartJoinYamlLines(plain));
  }
  return "";
}

export function extractSkillMeta(rawMarkdown, fallbackName = "") {
  const text = String(rawMarkdown ?? "").replace(/^\uFEFF/, "");
  const fmMatch = text.match(/^---[ \t]*\r?\n([\s\S]*?)\r?\n---[ \t]*(?:\r?\n|$)/);
  let name = "";
  let description = "";
  if (fmMatch) {
    const lines = fmMatch[1].split(/\r?\n/);
    name = parseYamlField(lines, "name");
    description = parseYamlField(lines, "description");
  }
  if (!name) name = String(fallbackName || "").trim();
  description = description.replace(/[\r\n\t]+/g, " ").replace(/\s{2,}/g, " ").trim();
  if (description.length > MAX_SKILL_DESC_CHARS) {
    description = `${description.slice(0, MAX_SKILL_DESC_CHARS - 3).trimEnd()}...`;
  }
  return { name, description };
}

async function readTextHead(filePath, maxBytes) {
  let fh = null;
  try {
    fh = await fs.open(filePath, "r");
    const buf = Buffer.allocUnsafe(maxBytes);
    const { bytesRead } = await fh.read(buf, 0, maxBytes, 0);
    if (bytesRead <= 0) return "";
    const slice = buf.subarray(0, bytesRead);
    if (slice.includes(0)) return "";
    return slice.toString("utf-8").replace(/^\uFEFF/, "");
  } catch {
    return null;
  } finally {
    if (fh) await fh.close().catch(() => {});
  }
}

function truncateAtLineBoundary(text, maxChars) {
  const s = String(text || "").trim();
  if (s.length <= maxChars) return s;
  const marker = "\n... [truncated]";
  const budget = Math.max(64, maxChars - marker.length);
  const sliced = s.slice(0, budget);
  const lastNl = sliced.lastIndexOf("\n");
  const cut = lastNl > budget * 0.5 ? sliced.slice(0, lastNl) : sliced;
  return `${cut.trimEnd()}${marker}`;
}

async function scanSkillsDir(skillsDir, { workspaceRoot = null, realRoots = null }) {
  let entries;
  try {
    entries = await fs.readdir(skillsDir, { withFileTypes: true });
  } catch {
    return [];
  }
  const found = [];
  for (const e of entries) {
    if (!e.isDirectory() && !e.isSymbolicLink()) continue;
    const skillDir = path.join(skillsDir, e.name);
    const skillFile = path.join(skillDir, "SKILL.md");
    if (isSensitivePath(skillFile)) continue;
    const realSkillFile = await fs.realpath(skillFile).catch(() => null);
    if (!realSkillFile || isSensitivePath(realSkillFile)) continue;
    if (workspaceRoot && realRoots && !isRealPathInsideRoots(realSkillFile, realRoots)) continue;
    const st = await fs.stat(realSkillFile).catch(() => null);
    if (!st || !st.isFile()) continue;
    const raw = await readTextHead(realSkillFile, MAX_SKILL_READ_BYTES);
    if (!raw) continue;
    const meta = extractSkillMeta(raw, e.name);
    if (!meta.name) continue;
    const relPath = workspaceRoot
      ? path.relative(workspaceRoot, skillFile).replace(/\\/g, "/")
      : "";
    found.push({
      name: meta.name,
      description: meta.description,
      relPath,
      scope: workspaceRoot ? "workspace" : "global",
    });
  }
  return found;
}

function isTruthyEnv(val) {
  const s = String(val ?? "").trim().toLowerCase();
  return s === "1" || s === "true" || s === "yes" || s === "on";
}

export function resolveIncludeGlobalContext(opts = {}, env = process.env) {
  if (opts.includeGlobal !== undefined) {
    return Boolean(opts.includeGlobal);
  }
  if (isTruthyEnv(env?.GEMINI_MCP_DISABLE_GLOBAL_CONTEXT)) {
    return false;
  }
  if (isTruthyEnv(env?.GEMINI_MCP_ENABLE_GLOBAL_CONTEXT)) {
    return true;
  }
  return false;
}

export async function discoverInitialContext(workspaces = [], opts = {}) {
  const homeDir = opts.homeDir !== undefined ? opts.homeDir : os.homedir();
  const includeGlobal = resolveIncludeGlobalContext(opts);
  const maxTotalChars = Math.max(512, Math.min(Number(opts.maxTotalChars || 8000), 12000));
  const maxAgentsPerFileChars = Math.max(256, Math.min(Number(opts.maxAgentsPerFileChars || 2800), 6000));
  const maxSkills = Math.max(0, Math.min(Number(opts.maxSkills ?? 50), 100));
  const rawPinned =
    opts.pinnedSkills !== undefined
      ? opts.pinnedSkills
      : (process.env.GEMINI_MCP_PINNED_SKILLS || "").split(",");
  const pinnedOrder = new Map();
  if (Array.isArray(rawPinned)) {
    for (const item of rawPinned) {
      const k = String(item || "").trim().toLowerCase();
      if (k && !pinnedOrder.has(k)) pinnedOrder.set(k, pinnedOrder.size);
    }
  }

  const realRoots = await getEffectiveRealRoots(
    workspaces,
    Array.isArray(opts.ceilingWorkspaces) ? opts.ceilingWorkspaces : null
  ).catch(() => []);
  const seenAgentRealPaths = new Set();
  const agentSections = [];
  const agentsFiles = [];

  const normKey = (p) => (process.platform === "win32" ? path.resolve(p).toLowerCase() : path.resolve(p));

  const tryLoadInstructionFile = async (candidate, label, { enforceRoots = false } = {}) => {
    if (isSensitivePath(candidate)) return false;
    const real = await fs.realpath(candidate).catch(() => null);
    if (!real || isSensitivePath(real)) return false;
    if (enforceRoots && !isRealPathInsideRoots(real, realRoots)) return false;
    const key = normKey(real);
    if (seenAgentRealPaths.has(key)) return false;
    const st = await fs.stat(real).catch(() => null);
    if (!st || !st.isFile()) return false;
    const raw = await readTextHead(real, MAX_READ_BYTES);
    if (!raw || !raw.trim()) return false;
    seenAgentRealPaths.add(key);
    const limit = enforceRoots ? maxAgentsPerFileChars : Math.min(1600, maxAgentsPerFileChars);
    const redacted = redactSensitiveText(raw.trim());
    agentSections.push(`### ${label}\n${truncateAtLineBoundary(redacted, limit)}`);
    agentsFiles.push(label);
    return true;
  };

  for (const wsRoot of realRoots) {
    const baseLabel = path.basename(wsRoot) || wsRoot;
    const loadedAgents = await tryLoadInstructionFile(path.join(wsRoot, "AGENTS.md"), `${baseLabel}/AGENTS.md`, {
      enforceRoots: true,
    });
    if (!loadedAgents) {
      await tryLoadInstructionFile(path.join(wsRoot, "GUIDE.md"), `${baseLabel}/GUIDE.md`, {
        enforceRoots: true,
      });
    }
  }

  if (includeGlobal && homeDir) {
    await tryLoadInstructionFile(path.join(homeDir, ".agents", "AGENTS.md"), "~/.agents/AGENTS.md", {
      enforceRoots: false,
    });
  }

  const skillMap = new Map();
  const registerSkills = (items) => {
    for (const s of items) {
      const k = s.name.toLowerCase();
      if (!skillMap.has(k)) skillMap.set(k, s);
    }
  };

  // Workspace-local skills take precedence over global skills.
  for (const wsRoot of realRoots) {
    for (const relDir of [".agents/skills", ".claude/skills", ".gemini/skills"]) {
      const items = await scanSkillsDir(path.join(wsRoot, relDir), { workspaceRoot: wsRoot, realRoots });
      registerSkills(items);
    }
  }

  if (includeGlobal && homeDir) {
    const globalRelDirs = [
      ".agents/skills",
      ".gemini/config/skills",
      ".claude/skills",
      ".codex/skills",
      ".cursor/skills",
    ];
    for (const relDir of globalRelDirs) {
      const items = await scanSkillsDir(path.join(homeDir, relDir), {});
      registerSkills(items);
    }
  }

  const allSkills = Array.from(skillMap.values()).sort((a, b) => {
    const ka = a.name.toLowerCase();
    const kb = b.name.toLowerCase();
    const pa = pinnedOrder.has(ka) ? pinnedOrder.get(ka) : Number.MAX_SAFE_INTEGER;
    const pb = pinnedOrder.has(kb) ? pinnedOrder.get(kb) : Number.MAX_SAFE_INTEGER;
    if (pa !== pb) return pa - pb;
    return a.name.localeCompare(b.name);
  });
  const shownSkills = allSkills.slice(0, maxSkills);

  if (agentSections.length === 0 && shownSkills.length === 0) {
    const emptyHash = crypto.createHash("sha256").update("").digest("hex").slice(0, 16);
    return {
      instructions: "",
      hash: emptyHash,
      summary: {
        hasInstructions: false,
        instructionsBytes: 0,
        agentsFiles: [],
        skillsCount: 0,
        totalSkillsFound: 0,
        globalContextEnabled: includeGlobal,
      },
    };
  }

  const parts = ["# Local Workspace Context"];
  if (agentSections.length > 0) {
    parts.push(`## Instructions\n${agentSections.join("\n\n")}`);
  }
  if (shownSkills.length > 0) {
    const lines = shownSkills.map((s) => {
      const desc = s.description ? redactSensitiveText(s.description) : "(no description)";
      const pathHint = s.relPath ? ` (path: ${s.relPath})` : "";
      return `- \`${s.name}\`: ${desc}${pathHint}`;
    });
    parts.push(`## Available Skills (${shownSkills.length}/${allSkills.length})\n${lines.join("\n")}`);
  }

  const combined = truncateAtLineBoundary(redactSensitiveText(parts.join("\n\n")), maxTotalChars);
  const hash = crypto.createHash("sha256").update(combined).digest("hex").slice(0, 16);

  return {
    instructions: combined,
    hash,
    summary: {
      hasInstructions: true,
      instructionsBytes: Buffer.byteLength(combined, "utf-8"),
      agentsFiles,
      skillsCount: shownSkills.length,
      totalSkillsFound: allSkills.length,
      globalContextEnabled: includeGlobal,
    },
  };
}
