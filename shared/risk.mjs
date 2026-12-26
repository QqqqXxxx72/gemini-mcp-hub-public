// Shared deterministic command risk classifier.

import { containsSensitiveCredential, isSensitivePathSegments } from "./sensitive.mjs";

const RANK = { safe: 0, moderate: 1, high: 2 };
const LEVELS = ["safe", "moderate", "high"];

const HIGH_RISK_RULES = [
  { name: "recursive_delete", re: /\b(?:rm\s+-[a-z]*r[a-z]*f|rm\s+-[a-z]*f[a-z]*r|remove-item\b[^\n]*-recurse|del\s+\/[sq]|rmdir\s+\/s|rd\s+\/s)\b/i },
  { name: "destructive_delete", re: /\b(?:rm|remove-item|del|erase|rmdir|rd)\b/i },
  { name: "privilege_escalation", re: /\b(?:sudo|su\s+-|runas)\b/i },
  { name: "disk_or_power", re: /\b(?:format-volume|format-disk|clear-disk|initialize-disk|diskpart|bcdedit|shutdown|stop-computer|restart-computer|mkfs|dd\s+if=)\b/i },
  { name: "remote_script_exec", re: /(?:curl|wget|irm|iwr|invoke-webrequest|invoke-restmethod)\b[^\n]*\|\s*(?:sh|bash|zsh|pwsh|powershell|iex)\b/i },
  { name: "obfuscated_or_eval", re: /\b(?:invoke-expression|iex)\b|(?:^|\s)-(?:e|ec|en|enc|enco|encod|encode|encoded|encodedcommand)\b|\bnode\s+(?:-[a-z]*e\b|--eval\b)|\bpython(?:3)?(?:\.exe)?\s+-c\b|\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]*\s-(?:c|command)\b/i },
  { name: "destructive_git", re: /\bgit\s+(?:push\s+(?:--force|-f)\b|reset\s+--hard\b|clean\s+-[a-z]*f[a-z]*d)/i },
  { name: "file_write_or_registry", re: /\b(?:set-content|out-file|add-content)\b|\b(?:reg(?:\.exe)?\s+(?:delete|add|import)|sc(?:\.exe)?\s+(?:delete|create|config)|net(?:\.exe)?\s+user)\b/i },
];

const MAX_COMMAND_LENGTH = 16384;
const CTRL_CHAR_RE = /[\u0000-\u001F\u007F]/;
const SHELL_METACHAR_RE = /[\r\n|&;><`$\\(){}@]/;
const PATH_ESCAPE_RE = /(?:^|[\s"'=])(?:\.\.(?:[/\\]|$)|[/\\]|~|[a-zA-Z]:)|(?:^|[\s"'=/\\])\.\.(?:$|[\s"'=/\\])/;
const UNQUOTED_HEAD_RE = /^[A-Za-z][A-Za-z0-9-]*(?:\s|$)/;
const SAFE_ECHO_DISALLOWED_RE = /[\[\]%!*?^~]|::/;
const SAFE_LIST_DIR_RE = /^[a-zA-Z0-9_.\-/]+$/;
const WIN_RESERVED_DEVICE_RE = /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i;

function tokenizeSimple(cmd) {
  const tokens = [];
  let current = "";
  let quote = null;
  let hasToken = false;

  for (let i = 0; i < cmd.length; i++) {
    const ch = cmd[i];
    if (quote) {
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

  if (quote !== null) return null;
  if (hasToken) tokens.push(current);
  return tokens.length ? tokens : null;
}

function parseSimpleRelativeDir(rawTarget) {
  if (typeof rawTarget !== "string" || !rawTarget || rawTarget !== rawTarget.trim()) {
    return null;
  }
  if (
    rawTarget.startsWith("-") ||
    rawTarget.startsWith("/") ||
    rawTarget.includes("..") ||
    rawTarget.includes("//") ||
    !SAFE_LIST_DIR_RE.test(rawTarget)
  ) {
    return null;
  }
  if (rawTarget === "." || rawTarget === "./") {
    return ".";
  }
  let norm = rawTarget.startsWith("./") ? rawTarget.slice(2) : rawTarget;
  if (norm.endsWith("/")) {
    norm = norm.slice(0, -1);
  }
  if (!norm) return ".";
  const segments = norm.split("/");
  for (const seg of segments) {
    if (!seg || seg === "." || seg === "..") return null;
    if (seg.startsWith(".")) return null;
    if (seg.endsWith(".") || seg.endsWith(" ")) return null;
    if (WIN_RESERVED_DEVICE_RE.test(seg)) return null;
  }
  if (isSensitivePathSegments(norm)) {
    return null;
  }
  return norm;
}

function classifyNativeReadCommand(command) {
  if (typeof command !== "string") {
    return { plan: null, reason: "unparseable_or_empty_command" };
  }
  const cmd = command;
  if (cmd.length > MAX_COMMAND_LENGTH) {
    return { plan: null, reason: "command_too_long" };
  }
  if (containsSensitiveCredential(cmd)) {
    return { plan: null, reason: "plaintext_credential" };
  }
  if (CTRL_CHAR_RE.test(cmd) || SHELL_METACHAR_RE.test(cmd) || PATH_ESCAPE_RE.test(cmd)) {
    return { plan: null, reason: "shell_metachar_or_path_escape" };
  }

  const trimmed = cmd.trim();
  if (!trimmed || !UNQUOTED_HEAD_RE.test(trimmed)) {
    return { plan: null, reason: "unparseable_or_empty_command" };
  }

  const tokens = tokenizeSimple(trimmed);
  if (!tokens) {
    return { plan: null, reason: "unparseable_or_empty_command" };
  }

  const head = tokens[0].toLowerCase();
  const rest = tokens.slice(1);

  if (head === "echo") {
    if (rest.some((arg) => arg.startsWith("-") || SAFE_ECHO_DISALLOWED_RE.test(arg))) {
      return { plan: null, reason: "shell_metachar_or_path_escape" };
    }
    return {
      plan: { kind: "echo", args: [...rest], text: rest.join(" ") },
      reason: null,
    };
  }
  if (head === "pwd" || head === "get-location") {
    return rest.length === 0
      ? { plan: { kind: "pwd" }, reason: null }
      : { plan: null, reason: "not_in_safe_allowlist" };
  }
  if (head === "whoami") {
    return rest.length === 0
      ? { plan: { kind: "whoami" }, reason: null }
      : { plan: null, reason: "not_in_safe_allowlist" };
  }
  if (head === "hostname") {
    return rest.length === 0
      ? { plan: { kind: "hostname" }, reason: null }
      : { plan: null, reason: "not_in_safe_allowlist" };
  }
  if (head === "node") {
    return rest.length === 1 && (rest[0] === "-v" || rest[0] === "--version")
      ? { plan: { kind: "node_version" }, reason: null }
      : { plan: null, reason: "not_in_safe_allowlist" };
  }
  if (head === "ls" || head === "dir" || head === "get-childitem") {
    if (rest.length === 0) {
      return { plan: { kind: "list_dir", target: "." }, reason: null };
    }
    if (rest.length === 1) {
      const target = parseSimpleRelativeDir(rest[0]);
      if (target !== null) {
        return { plan: { kind: "list_dir", target }, reason: null };
      }
    }
    return { plan: null, reason: "not_in_safe_allowlist" };
  }

  return { plan: null, reason: "not_in_safe_allowlist" };
}

export function parseNativeReadCommand(command) {
  return classifyNativeReadCommand(command).plan;
}

export function assessCommandRisk(command, modelRisk = "safe") {
  const cmd = String(command || "");
  const normalizedModel = LEVELS.includes(String(modelRisk).toLowerCase())
    ? String(modelRisk).toLowerCase()
    : "moderate";

  if (cmd.length > MAX_COMMAND_LENGTH) {
    return {
      riskLevel: "high",
      matchedRules: ["command_too_long"],
    };
  }

  let rank = RANK[normalizedModel];
  const matchedRules = [];

  if (containsSensitiveCredential(cmd)) {
    rank = Math.max(rank, RANK.high);
    matchedRules.push("plaintext_credential");
  }

  for (const rule of HIGH_RISK_RULES) {
    if (rule.re.test(cmd)) {
      rank = Math.max(rank, RANK.high);
      matchedRules.push(rule.name);
    }
  }

  const allowCheck = classifyNativeReadCommand(cmd);
  if (!allowCheck.plan) {
    rank = Math.max(rank, RANK.moderate);
    if (allowCheck.reason) matchedRules.push(allowCheck.reason);
  }

  return {
    riskLevel: LEVELS[rank],
    matchedRules,
  };
}
