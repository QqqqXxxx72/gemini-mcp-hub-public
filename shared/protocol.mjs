// Shared MCP schemas and JSON-RPC helpers used by both Worker and Node client.

export const SUPPORTED_MCP_PROTOCOL_VERSIONS = ["2025-11-25", "2025-06-18", "2025-03-26"];
export const MCP_PROTOCOL_VERSION = SUPPORTED_MCP_PROTOCOL_VERSIONS[0];

const makeAnnotations = (readOnlyHint, destructiveHint, idempotentHint, openWorldHint) => ({
  readOnlyHint,
  destructiveHint,
  idempotentHint,
  openWorldHint,
});

const READ_ONLY_ANNOTATIONS = makeAnnotations(true, false, true, false);

const stringField = (description) => (description === undefined ? { type: "string" } : { type: "string", description });
const integerField = (description) => ({ type: "integer", description });
const booleanField = (description) => (description === undefined ? { type: "boolean" } : { type: "boolean", description });
const enumField = (values, description) => ({ type: "string", enum: [...values], description });
const objectSchema = (properties, required) =>
  required ? { type: "object", properties, required: [...required] } : { type: "object", properties };
const objectArrayField = (minItems, maxItems, description, items) => ({
  type: "array",
  minItems,
  maxItems,
  description,
  items,
});
const toolDefinition = (name, description, annotations, inputSchema) => ({
  name,
  description,
  annotations,
  inputSchema,
});
const hunkItemSchema = (targetDescription, replacementDescription, replaceAllDescription) =>
  objectSchema(
    {
      target: stringField(targetDescription),
      replacement: stringField(replacementDescription),
      replace_all: booleanField(replaceAllDescription),
    },
    ["target", "replacement"]
  );
const verifyFields = (verifyDescription, rollbackDescription) => ({
  verify: stringField(verifyDescription),
  verify_cwd: stringField("Working directory for verify command (default primary workspace)."),
  verify_timeout_sec: integerField("Timeout in seconds for verify command (1-180, default 45)."),
  rollback_on_fail: booleanField(rollbackDescription),
  compact: booleanField("Condense verify output (default true)."),
  approval_id: stringField("Fetch approved verification by ID."),
  reason: stringField("Chinese explanation for verify approval."),
});

export const TOOLS_SCHEMA = [
  toolDefinition(
    "list_dir",
    "List a directory, including entries omitted by tree searches.",
    READ_ONLY_ANNOTATIONS,
    objectSchema({
      path: stringField("Directory inside a workspace."),
    })
  ),
  toolDefinition(
    "read_file",
    "Read UTF-8 lines and return a SHA-256 prefix for editing.",
    READ_ONLY_ANNOTATIONS,
    objectSchema(
      {
        path: stringField("File path to read."),
        start_line: integerField("Optional 1-based start line number for slice reading."),
        end_line: integerField("Inclusive end line, default start_line + 399."),
        max_bytes: integerField("Maximum bytes to read before slicing (default 200000, max 2000000)."),
        if_sha256: stringField("Reuse read_tag (full:<hex> or L<start>-<end>:<hex>) to skip unchanged body."),
      },
      ["path"]
    )
  ),
  toolDefinition(
    "write_file",
    "Write UTF-8. Files over 5 MiB cannot be checkpointed or overwritten.",
    makeAnnotations(false, true, true, false),
    objectSchema(
      {
        path: stringField("File path to create or overwrite."),
        content: stringField("UTF-8 file content."),
        expected_sha256: stringField(
          "Match existing bytes by SHA-256 (16–64 hex or sha256:<16hex>)."
        ),
      },
      ["path", "content"]
    )
  ),
  toolDefinition(
    "edit_file",
    "Replace unique text unless replace_all is set. Each stage must fit 5 MiB.",
    makeAnnotations(false, true, false, false),
    objectSchema(
      {
        path: stringField("Target file path."),
        target: stringField("Exact existing text to replace (single-hunk mode)."),
        replacement: stringField("New replacement text (single-hunk mode)."),
        replace_all: booleanField("Replace all matches (default false)."),
        edits: objectArrayField(
          1,
          20,
          "Apply hunks in order before writing.",
          hunkItemSchema(
            "Exact existing text to replace.",
            "Replacement text.",
            "Replace all occurrences for this hunk (default false)."
          )
        ),
        expected_sha256: stringField(
          "Match existing bytes by SHA-256 (16–64 hex or sha256:<16hex>)."
        ),
        ...verifyFields(
          "Optional shell command to verify changes immediately after writing.",
          "Try restoring checkpoints on verify failure. Check rolledBack."
        ),
      },
      ["path"]
    )
  ),
  toolDefinition(
    "delete_file",
    "Delete a file up to 5 MiB or empty directory. Auto requires approval.",
    makeAnnotations(false, true, true, false),
    objectSchema(
      {
        path: stringField("Target file or empty directory path."),
        reason: stringField(
          "Explain the action and reason in Chinese for human approval."
        ),
        approval_id: stringField("Optional approval_id returned earlier after Web Console approval."),
      },
      ["path", "reason"]
    )
  ),
  toolDefinition(
    "grep_search",
    "Search text or regex recursively inside an allowed workspace, skipping heavy dirs and sensitive credential files.",
    READ_ONLY_ANNOTATIONS,
    objectSchema(
      {
        pattern: stringField("Substring or regex pattern to search for."),
        path: stringField("Directory or file to search (default '.')."),
        max_results: integerField("Max matching lines to return (default 100)."),
      },
      ["pattern"]
    )
  ),
  toolDefinition(
    "find_files",
    "Find files by glob pattern or filename substring inside an allowed workspace, skipping heavy dirs and sensitive credential files.",
    READ_ONLY_ANNOTATIONS,
    objectSchema(
      {
        pattern: stringField("Glob pattern (e.g. '*.mjs', 'worker/**/*.mjs') or case-insensitive filename substring."),
        path: stringField("Root directory to search (default '.')."),
        max_results: integerField("Max matched paths to return (default 100, max 500)."),
      },
      ["pattern"]
    )
  ),
  toolDefinition(
    "project_tree",
    "Return a fast indented directory tree skipping heavy dirs (node_modules, .git, .venv, etc.).",
    READ_ONLY_ANNOTATIONS,
    objectSchema({
      path: stringField("Root directory (default '.')."),
      max_depth: integerField("Maximum traversal depth (default 3)."),
    })
  ),
  toolDefinition(
    "run_command",
    "Run a workspace command. On approval, retry with approval_id.",
    makeAnnotations(false, true, false, true),
    objectSchema(
      {
        command: stringField("Command string to run."),
        cwd: stringField("Working directory (default primary workspace)."),
        timeout_sec: integerField("Timeout in seconds (1-300, default 30)."),
        compact: booleanField("Condense output (default true; false for full)."),
        risk_level: enumField(["safe", "moderate", "high"], "Self-assessed risk level (deterministic rules also apply)."),
        reason: stringField(
          "Explain the action and reason in Chinese for human approval."
        ),
        approval_id: stringField("Optional approval_id returned earlier after Web Console approval."),
      },
      ["command", "reason"]
    )
  ),
  toolDefinition(
    "system_info",
    "Show OS, Node.js, workspaces and policy. Optional project metadata.",
    READ_ONLY_ANNOTATIONS,
    objectSchema({
      project_path: stringField("Optional project root dir for read-only git/npm metadata check."),
    })
  ),
  toolDefinition(
    "read_files_batch",
    "Read 1–10 UTF-8 files with individual line ranges and hashes.",
    READ_ONLY_ANNOTATIONS,
    objectSchema(
      {
        files: objectArrayField(
          1,
          10,
          "List of 1-10 file read requests.",
          objectSchema(
            {
              path: stringField("File path to read."),
              start_line: integerField("Optional 1-based start line number."),
              end_line: integerField("Optional 1-based inclusive end line number."),
              max_bytes: integerField("Maximum bytes to read before slicing (default 60000, max 500000)."),
              if_sha256: stringField("Reuse read_tag (full:<hex> or L<start>-<end>:<hex>) to skip unchanged body."),
            },
            ["path"]
          )
        ),
      },
      ["files"]
    )
  ),
  toolDefinition(
    "search_batch",
    "Run 1–8 queries: grep (text), find (filenames), tree (structure), list (directory).",
    READ_ONLY_ANNOTATIONS,
    objectSchema(
      {
        queries: objectArrayField(
          1,
          8,
          "List of 1-8 search, tree, or directory-list queries.",
          objectSchema(
            {
              type: enumField(["grep", "find", "tree", "list"], "Query kind."),
              pattern: stringField("Search text/regex (for grep) or glob/substring (for find)."),
              path: stringField("Root directory or file to inspect (default '.')."),
              max_results: integerField("Max matched entries for grep/find (default 30, max 200)."),
              max_depth: integerField("Max traversal depth for tree (default 3, max 10)."),
            },
            ["type"]
          )
        ),
      },
      ["queries"]
    )
  ),
  toolDefinition(
    "checkpoints",
    "List snapshots or restore files with preflight checks.",
    makeAnnotations(false, true, false, false),
    objectSchema(
      {
        action: enumField(["list", "restore", "restore_batch"], "Operation to perform."),
        checkpoint_id: stringField("Checkpoint ID (required when action is 'restore')."),
        checkpoint_ids: {
          type: "array",
          minItems: 1,
          maxItems: 50,
          items: stringField(),
          description: "Required for restore_batch.",
        },
        batch_id: stringField("Optional batch identifier associated with 'restore_batch'."),
        limit: integerField("Max snapshots to return when action is 'list' (default 20, max 50)."),
        path_filter: stringField("Optional case-insensitive path substring filter when action is 'list'."),
      },
      ["action"]
    )
  ),
  toolDefinition(
    "edit_files_batch",
    "Edit 1–10 files (up to 5 MiB each) with CAS, verify and rollback.",
    makeAnnotations(false, false, false, false),
    objectSchema(
      {
        files: objectArrayField(
          1,
          10,
          "Use path with target/replacement or edits.",
          objectSchema(
            {
              path: stringField("Target file path."),
              target: stringField("Exact text to replace."),
              replacement: stringField("Replacement text."),
              replace_all: booleanField("Replace all occurrences (default false)."),
              edits: {
                type: "array",
                items: hunkItemSchema(),
              },
              expected_sha256: stringField(
                "Match existing bytes by SHA-256 (16–64 hex or sha256:<16hex>)."
              ),
            },
            ["path"]
          )
        ),
        ...verifyFields(
          "Optional shell command to verify all batch edits after writing.",
          "Try restoring checkpoints on verify failure. Check rolledBack."
        ),
      },
      ["files"]
    )
  ),
  toolDefinition(
    "batch_tools",
    "Run 1–12 steps. No nesting or cross-tool rollback. Poll via job_status.",
    makeAnnotations(false, false, false, false),
    objectSchema(
      {
        steps: objectArrayField(
          1,
          12,
          "Ordered steps. No nested batch_tools.",
          objectSchema(
            {
              tool: stringField("Target tool name."),
              arguments: { type: "object", description: "Arguments passed to the tool." },
              id: stringField("Optional step label."),
            },
            ["tool"]
          )
        ),
        mode: enumField(["sequential", "parallel"], "Execution mode (default sequential)."),
        stop_on_error: booleanField("Stop remaining sequential steps on first error (default true)."),
        reason: stringField("Chinese summary for approval."),
        approval_id: stringField("Optional approval_id after Web Console approval."),
      },
      ["steps"]
    )
  ),
  toolDefinition(
    "job_status",
    "Get, wait for, list or cancel background jobs.",
    makeAnnotations(false, false, true, false),
    objectSchema({
      action: enumField(["get", "list", "cancel"], "Default get with job_id, otherwise list."),
      job_id: stringField("Target background job ID (for 'get' or 'cancel')."),
      wait_sec: integerField("Wait 0–25 seconds (default 0)."),
    })
  ),
  toolDefinition(
    "git_diff",
    "Show staged or working tree changes, including untracked files for working tree diffs.",
    READ_ONLY_ANNOTATIONS,
    objectSchema({
      path: stringField("Workspace directory or file inside repo (default '.')."),
      paths: {
        type: "array",
        maxItems: 20,
        items: stringField(),
        description: "Optional list of workspace paths to restrict the diff.",
      },
      staged: booleanField("Diff staged index changes (--cached, default false)."),
      base_ref: stringField("Optional git ref/commit to diff against (e.g. 'HEAD', 'HEAD~1')."),
      context_lines: integerField("Unified diff context lines (0-20, default 3)."),
      stat_only: booleanField("Return --stat summary only instead of patch hunks (default false)."),
      max_bytes: integerField("Max output bytes (1024-500000, default 96000)."),
    })
  ),
  toolDefinition(
    "code_outline",
    "List declarations with line ranges for a file or directory.",
    READ_ONLY_ANNOTATIONS,
    objectSchema({
      path: stringField("Source file or directory inside an allowed workspace (default '.')."),
      max_files: integerField("Max files when outlining a directory (1-100, default 30)."),
      max_depth: integerField("Max directory traversal depth (0-10, default 4)."),
      max_bytes: integerField("Max output bytes (1024-200000, default 64000)."),
    })
  ),
  toolDefinition(
    "code_diagnostics",
    "Check syntax. Project checkers require local opt-in and write access.",
    makeAnnotations(false, false, false, false),
    objectSchema({
      path: stringField("Project dir or file (default '.')."),
      timeout_sec: integerField("Total timeout 1-120s (default 60)."),
    })
  ),
];

export const CATALOG_TOOLS_SCHEMA = [
  toolDefinition(
    "hub_search",
    "Search external MCP Hub tools (including servers in catalog mode) and inspect their input schemas.",
    READ_ONLY_ANNOTATIONS,
    objectSchema({
      query: stringField("Case-insensitive keyword filter against tool name, server ID, or description."),
      server_id: stringField("Optional external MCP server ID filter."),
      limit: integerField("Maximum tools to return (1-50, default 20)."),
    })
  ),
  toolDefinition(
    "hub_call",
    "Invoke an external MCP Hub tool by name (supports servers in catalog mode while enforcing all security & approval policies).",
    makeAnnotations(false, false, false, true),
    objectSchema(
      {
        tool: stringField("Exact exposed external tool name returned by hub_search (e.g. pw__browser_navigate)."),
        arguments: { type: "object", description: "Arguments object passed to the target external tool." },
        reason: stringField("Optional concise Chinese explanation shown if Web Console approval is required."),
        approval_id: stringField("Optional approval_id after Web Console approval."),
      },
      ["tool"]
    )
  ),
];

// Self-describing fields keep their types and constraints. Keep full sentences for the rest.
const implicitFields = new Set(["path", "content", "command"]);
function slimSchemaNode(node, depth = 0, field = "") {
  if (!node || typeof node !== "object") return node;
  const out = {};
  for (const [k, v] of Object.entries(node)) {
    if (k === "description") {
      if (depth < 2 && !implicitFields.has(field)) out[k] = v;
      continue;
    }
    if (k === "properties" && v && typeof v === "object") {
      const props = {};
      for (const [pk, pv] of Object.entries(v)) {
        props[pk] = slimSchemaNode(pv, depth + 1, pk);
      }
      out.properties = props;
      continue;
    }
    if (k === "items" && v && typeof v === "object") {
      out.items = slimSchemaNode(v, depth + 1);
      continue;
    }
    out[k] = v;
  }
  return out;
}

// Search aliases & default-merged aliases stay callable and remain listed in compat mode.
const searchAliases = new Set(["grep_search", "find_files", "project_tree"]);
const defaultMergedAliases = new Set(["list_dir", "edit_file"]);
const SLIM_TOOLS_SCHEMA = TOOLS_SCHEMA.filter((t) => !searchAliases.has(t.name)).map((t) => ({
  ...t,
  inputSchema: slimSchemaNode(t.inputSchema),
}));
export const DEFAULT_TOOLS_SCHEMA = SLIM_TOOLS_SCHEMA.filter((t) => !defaultMergedAliases.has(t.name));
const extended = new Set(["list_dir", "git_diff", "code_outline", "code_diagnostics"]);
export const COMPACT_TOOLS_SCHEMA = SLIM_TOOLS_SCHEMA.filter((t) => !extended.has(t.name));

export function isSchemaMode(mode) {
  return mode === "default" || mode === "compat" || mode === "compact";
}

export function builtinSchemas(mode) {
  if (mode === "compat") return TOOLS_SCHEMA;
  return mode === "compact" ? COMPACT_TOOLS_SCHEMA : DEFAULT_TOOLS_SCHEMA;
}

export function jsonRpcOk(id, result) {
  return { jsonrpc: "2.0", id, result };
}

export function jsonRpcErr(id, code, message) {
  return { jsonrpc: "2.0", id: id ?? null, error: { code, message } };
}
