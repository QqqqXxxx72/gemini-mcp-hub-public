// SQLite schema initialization, migrations, audit formatting, and queries for RelayHub Durable Object.

import { compactResultForJsonCap } from "./relay-retention.mjs";
import { redactSensitiveText } from "../shared/sensitive.mjs";
import { formatApprovalForUi, getApprovalExecutionTimeoutMs } from "./relay-approval.mjs";

export const APPROVAL_RESULT_MAX_BYTES = 262144;
export const UI_PREVIEW_MAX_CHARS = 256;

export function summarizeCommand(row) {
  if (!row) return null;
  const stdout = String(row.stdout || "");
  const stderr = String(row.stderr || "");
  const hasFull = stdout.length > UI_PREVIEW_MAX_CHARS || stderr.length > UI_PREVIEW_MAX_CHARS;
  return {
    id: row.id,
    command: row.command,
    cwd: row.cwd || "",
    risk_level: row.risk_level,
    status: row.status,
    exit_code: row.exit_code,
    stdout_preview: hasFull ? stdout.slice(0, UI_PREVIEW_MAX_CHARS) : stdout,
    stderr_preview: hasFull ? stderr.slice(0, UI_PREVIEW_MAX_CHARS) : stderr,
    has_full_output: hasFull,
    duration_ms: row.duration_ms,
    created_at: row.created_at,
  };
}

export function sanitizeContentBlockForAudit(block) {
  if (!block || typeof block !== "object" || Array.isArray(block)) return block;
  if (block.type === "text" && typeof block.text === "string") {
    return { ...block, text: redactSensitiveText(block.text) };
  }
  if (block.type === "image") {
    return block;
  }
  const out = {};
  for (const [k, v] of Object.entries(block)) {
    if (typeof v === "string") out[k] = redactSensitiveText(v);
    else if (Array.isArray(v)) out[k] = v.map((item) => (typeof item === "string" ? redactSensitiveText(item) : item));
    else out[k] = v;
  }
  return out;
}

export function capApprovalResultJson(res) {
  const sanitizedContent = Array.isArray(res?.content) ? res.content.map(sanitizeContentBlockForAudit) : null;
  const ok = Boolean(res?.ok);
  const text = redactSensitiveText(String(res?.text ?? ""));
  return compactResultForJsonCap({
    ok,
    text,
    content: sanitizedContent,
    maxBytes: APPROVAL_RESULT_MAX_BYTES,
    capLabel: "256KB approval storage cap",
  });
}

export function ensureRelaySchema(sql) {
  try {
    const r = sql.exec("SELECT value FROM kv WHERE key = '_schema_ver'").toArray();
    if (r.length && r[0].value === '"6"') {
      return;
    }
  } catch {}

  sql.exec(`
    CREATE TABLE IF NOT EXISTS kv (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS approvals (
      id TEXT PRIMARY KEY,
      kind TEXT NOT NULL DEFAULT 'command',
      args_json TEXT NOT NULL DEFAULT '',
      command TEXT NOT NULL,
      cwd TEXT,
      timeout_sec INTEGER NOT NULL,
      risk_level TEXT NOT NULL,
      reason TEXT,
      matched_rules TEXT,
      status TEXT NOT NULL,
      result_json TEXT,
      created_at INTEGER NOT NULL,
      started_at INTEGER,
      resolved_at INTEGER,
      rpc_id TEXT NOT NULL DEFAULT '',
      deadline_at INTEGER
    );
  `);

  const apCols = sql.exec("PRAGMA table_info(approvals)").toArray();
  if (!apCols.some((c) => c.name === "kind")) {
    sql.exec("ALTER TABLE approvals ADD COLUMN kind TEXT NOT NULL DEFAULT 'command'");
  }
  if (!apCols.some((c) => c.name === "args_json")) {
    sql.exec("ALTER TABLE approvals ADD COLUMN args_json TEXT NOT NULL DEFAULT ''");
  }
  if (!apCols.some((c) => c.name === "started_at")) {
    sql.exec("ALTER TABLE approvals ADD COLUMN started_at INTEGER");
  }
  if (!apCols.some((c) => c.name === "rpc_id")) {
    sql.exec("ALTER TABLE approvals ADD COLUMN rpc_id TEXT NOT NULL DEFAULT ''");
  }
  if (!apCols.some((c) => c.name === "deadline_at")) {
    sql.exec("ALTER TABLE approvals ADD COLUMN deadline_at INTEGER");
  }

  const cmdCols = sql.exec("PRAGMA table_info(commands)").toArray();
  if (cmdCols.length && !cmdCols.some((c) => c.name === "seq")) {
    sql.exec(`
      DROP INDEX IF EXISTS idx_commands_created_at;
      ALTER TABLE commands RENAME TO commands_v1;
      CREATE TABLE commands (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        id TEXT UNIQUE NOT NULL,
        command TEXT NOT NULL,
        cwd TEXT,
        risk_level TEXT NOT NULL,
        status TEXT NOT NULL,
        exit_code INTEGER,
        stdout TEXT,
        stderr TEXT,
        duration_ms INTEGER,
        created_at INTEGER NOT NULL
      );
      INSERT INTO commands (id, command, cwd, risk_level, status, exit_code, stdout, stderr, duration_ms, created_at)
      SELECT id, command, cwd, risk_level, status, exit_code, stdout, stderr, duration_ms, created_at
      FROM commands_v1 ORDER BY created_at ASC;
      DROP TABLE commands_v1;
    `);
  } else if (!cmdCols.length) {
    sql.exec(`
      CREATE TABLE IF NOT EXISTS commands (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        id TEXT UNIQUE NOT NULL,
        command TEXT NOT NULL,
        cwd TEXT,
        risk_level TEXT NOT NULL,
        status TEXT NOT NULL,
        exit_code INTEGER,
        stdout TEXT,
        stderr TEXT,
        duration_ms INTEGER,
        created_at INTEGER NOT NULL
      );
    `);
  }

  const diffCols = sql.exec("PRAGMA table_info(diffs)").toArray();
  if (diffCols.length && !diffCols.some((c) => c.name === "seq")) {
    const hasChk = diffCols.some((c) => c.name === "checkpoint_id");
    sql.exec(`
      DROP INDEX IF EXISTS idx_diffs_created_at;
      ALTER TABLE diffs RENAME TO diffs_v1;
      CREATE TABLE diffs (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        id TEXT UNIQUE NOT NULL,
        tool TEXT NOT NULL,
        file_path TEXT NOT NULL,
        diff_text TEXT NOT NULL,
        checkpoint_id TEXT NOT NULL DEFAULT '',
        batch_id TEXT NOT NULL DEFAULT '',
        batch_items_json TEXT NOT NULL DEFAULT '',
        created_at INTEGER NOT NULL
      );
      INSERT INTO diffs (id, tool, file_path, diff_text, checkpoint_id, created_at)
      SELECT id, tool, file_path, diff_text, ${hasChk ? "checkpoint_id" : "''"}, created_at
      FROM diffs_v1 ORDER BY created_at ASC;
      DROP TABLE diffs_v1;
    `);
  } else if (!diffCols.length) {
    sql.exec(`
      CREATE TABLE IF NOT EXISTS diffs (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        id TEXT UNIQUE NOT NULL,
        tool TEXT NOT NULL,
        file_path TEXT NOT NULL,
        diff_text TEXT NOT NULL,
        checkpoint_id TEXT NOT NULL DEFAULT '',
        batch_id TEXT NOT NULL DEFAULT '',
        batch_items_json TEXT NOT NULL DEFAULT '',
        created_at INTEGER NOT NULL
      );
    `);
  } else {
    if (!diffCols.some((c) => c.name === "batch_id")) {
      sql.exec("ALTER TABLE diffs ADD COLUMN batch_id TEXT NOT NULL DEFAULT ''");
    }
    if (!diffCols.some((c) => c.name === "batch_items_json")) {
      sql.exec("ALTER TABLE diffs ADD COLUMN batch_items_json TEXT NOT NULL DEFAULT ''");
    }
  }

  sql.exec(`
    CREATE TABLE IF NOT EXISTS jobs (
      id TEXT PRIMARY KEY,
      rpc_id TEXT UNIQUE NOT NULL,
      tool_name TEXT NOT NULL,
      summary TEXT NOT NULL,
      status TEXT NOT NULL,
      result_json TEXT,
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL,
      timeout_ms INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS ephemeral_approvals (
      id TEXT PRIMARY KEY,
      kind TEXT NOT NULL,
      conn_id TEXT NOT NULL DEFAULT '',
      sealed_blob TEXT NOT NULL,
      expires_at INTEGER NOT NULL,
      byte_size INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_approvals_created_at ON approvals (created_at DESC, id);
    CREATE INDEX IF NOT EXISTS idx_approvals_status_created ON approvals (status, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_approvals_active_deadline ON approvals (status, deadline_at ASC);
    CREATE INDEX IF NOT EXISTS idx_approvals_rpc_id ON approvals (rpc_id);
    CREATE INDEX IF NOT EXISTS idx_jobs_status_updated ON jobs (status, updated_at DESC);
    CREATE INDEX IF NOT EXISTS idx_jobs_rpc_id ON jobs (rpc_id);
    CREATE INDEX IF NOT EXISTS idx_ephemeral_approvals_expires ON ephemeral_approvals (expires_at ASC);
  `);
  sql.exec(
    "INSERT INTO kv (key, value) VALUES ('_schema_ver', '\"6\"') ON CONFLICT(key) DO UPDATE SET value = excluded.value"
  );
}

export function reconcileStaleJobsSql(sql, now) {
  const candidates = sql
    .exec(
      `SELECT id, rpc_id, tool_name, summary, created_at, timeout_ms
       FROM jobs
       WHERE status = 'running'
         AND (created_at + timeout_ms + 15000) < ?`,
      now
    )
    .toArray();
  const expiredJobs = [];
  const errJson = JSON.stringify({ ok: false, text: "Error: Background job timed out or was interrupted before completion." });
  for (const job of candidates) {
    const cur = sql.exec(
      `UPDATE jobs
       SET status = 'error',
           result_json = ?,
           updated_at = ?
       WHERE id = ? AND status = 'running'`,
      errJson,
      now,
      job.id
    );
    if ((cur?.rowsWritten || 0) === 1) {
      expiredJobs.push(job);
    }
  }
  const row = sql.exec("SELECT COUNT(*) AS cnt FROM jobs WHERE status = 'running'").toArray()[0];
  return { changed: expiredJobs.length > 0, activeJobCount: Number(row?.cnt || 0), expiredJobs };
}

export function reconcileStaleApprovalsSql(sql, now, getExecTimeoutMs = getApprovalExecutionTimeoutMs) {
  const candidates = sql
    .exec(
      `SELECT id, kind, command, args_json, timeout_sec, risk_level, reason, matched_rules, status, created_at, started_at, resolved_at, rpc_id
       FROM approvals WHERE status = 'executing'`
    )
    .toArray();
  const expiredApprovals = [];
  const errJson = JSON.stringify({ ok: false, text: "Error: Execution interrupted or timed out before completion." });
  for (const ap of candidates) {
    const deadline = Number(ap.started_at || ap.created_at) + getExecTimeoutMs(ap);
    if (deadline <= now) {
      const cur = sql.exec(
        `UPDATE approvals
         SET status = 'error', result_json = ?, resolved_at = ?
         WHERE id = ? AND status = 'executing' AND COALESCE(rpc_id, '') = ?`,
        errJson,
        now,
        ap.id,
        ap.rpc_id || ""
      );
      if ((cur?.rowsWritten || 0) === 1) {
        expiredApprovals.push(ap);
      }
    }
  }
  const curExp = sql.exec(
    `UPDATE approvals
     SET status = 'expired',
         resolved_at = ?
     WHERE status = 'pending'
       AND created_at < ?`,
    now,
    now - 86400000
  );
  const changed = expiredApprovals.length > 0 || (curExp?.rowsWritten || 0) > 0;
  const row = sql
    .exec("SELECT COUNT(*) AS cnt FROM approvals WHERE status IN ('pending', 'executing')")
    .toArray()[0];
  return { changed, activeApprovalCount: Number(row?.cnt || 0), expiredApprovals };
}

export function queryApprovalsSql(sql) {
  return sql
    .exec(
      `SELECT id, kind, args_json, command, cwd, timeout_sec, risk_level, reason, matched_rules, status, created_at, started_at, resolved_at
       FROM approvals ORDER BY created_at DESC LIMIT 30`
    )
    .toArray()
    .map(formatApprovalForUi);
}

export function queryCommandsSql(sql, extRingBuffer = [], summarize = false) {
  const rows = sql
    .exec(
      `SELECT id, command, cwd, risk_level, status, exit_code, stdout, stderr, duration_ms, created_at
       FROM commands ORDER BY seq DESC LIMIT 40`
    )
    .toArray();
  const merged = extRingBuffer.length
    ? [...extRingBuffer, ...rows].sort((a, b) => Number(b.created_at || 0) - Number(a.created_at || 0)).slice(0, 40)
    : rows;
  return summarize ? merged.map(summarizeCommand) : merged;
}

export function queryDiffsSql(sql) {
  const rows = sql
    .exec(
      "SELECT id, tool, file_path, diff_text, checkpoint_id, batch_id, batch_items_json, created_at FROM diffs ORDER BY seq DESC LIMIT 30"
    )
    .toArray();
  return rows.map((r) => {
    let batchItems = null;
    if (r.batch_items_json) {
      try {
        const parsed = JSON.parse(r.batch_items_json);
        if (Array.isArray(parsed) && parsed.length > 0) batchItems = parsed;
      } catch {}
    }
    return {
      id: r.id,
      tool: r.tool,
      file_path: r.file_path,
      diff_text: r.diff_text,
      checkpoint_id: r.checkpoint_id || "",
      batch_id: r.batch_id || "",
      batch_items: batchItems,
      created_at: r.created_at,
    };
  });
}

export function queryJobsSql(sql) {
  return sql
    .exec("SELECT id, tool_name, summary, status, created_at, updated_at, timeout_ms FROM jobs ORDER BY created_at DESC LIMIT 20")
    .toArray();
}
