// Transport-independent MCP configuration and result handling.
import { redactSensitiveText } from "../shared/sensitive.mjs";

const MAX_TEXT_BYTES = 256 * 1024;
const MAX_TOTAL_PAYLOAD_BYTES = 750 * 1024;

export function expandTemplateStr(val, vars) {
  return String(val)
    .replace(/\$\{PROJECT_ROOT\}/g, vars.PROJECT_ROOT || "")
    .replace(/\$\{STATE_DIR\}/g, vars.STATE_DIR || "")
    .replace(/\$\{HOME\}/g, vars.HOME || "");
}

export function buildAbortError(signal, fallback = "Cancelled") {
  const reason = signal?.reason;
  if (reason instanceof Error) return reason;
  if (typeof reason === "string" && reason) return new Error(reason);
  return new Error(fallback);
}

function truncateUtf8(str, maxBytes) {
  const buf = Buffer.from(String(str || ""), "utf-8");
  if (buf.length <= maxBytes) return { text: buf.toString("utf-8"), bytes: buf.length, truncated: false };
  const sliced = buf.subarray(0, Math.max(0, maxBytes)).toString("utf-8");
  const suffix = "\n... [truncated due to relay size limit]";
  return {
    text: `${sliced}${suffix}`,
    bytes: Buffer.byteLength(sliced, "utf-8") + Buffer.byteLength(suffix, "utf-8"),
    truncated: true,
  };
}

export function normalizeMcpContent(rawContentOrResult, isError = false, opts = {}) {
  const requireValid = Boolean(opts?.requireValidResult);
  let rawContent;
  if (requireValid) {
    if (!rawContentOrResult || typeof rawContentOrResult !== "object") {
      throw new Error("Malformed tools/call result: expected object");
    }
    if (Array.isArray(rawContentOrResult)) {
      rawContent = rawContentOrResult;
    } else if (Array.isArray(rawContentOrResult.content)) {
      rawContent = rawContentOrResult.content;
    } else if (rawContentOrResult.structuredContent !== undefined) {
      rawContent = [{ type: "text", text: redactSensitiveText(JSON.stringify(rawContentOrResult.structuredContent)) }];
    } else {
      throw new Error("Malformed tools/call result: missing content or structuredContent");
    }
  } else {
    rawContent = rawContentOrResult;
  }
  const items = Array.isArray(rawContent) ? rawContent : [];
  const normalized = [];
  let totalBytes = 0;

  for (const item of items) {
    if (!item || typeof item !== "object") continue;

    if (item.type === "text") {
      const remain = Math.max(0, MAX_TOTAL_PAYLOAD_BYTES - totalBytes);
      if (remain <= 64) {
        normalized.push({ type: "text", text: "[text omitted: exceeds 750KB relay limit]" });
        break;
      }
      const cap = Math.min(MAX_TEXT_BYTES, remain);
      const { text, bytes } = truncateUtf8(redactSensitiveText(item.text ?? ""), cap);
      normalized.push({ type: "text", text });
      totalBytes += bytes;
      continue;
    }

    if (item.type === "image") {
      const dataStr = typeof item.data === "string" ? item.data : "";
      const byteLen = Buffer.byteLength(dataStr, "utf-8");
      if (!dataStr || totalBytes + byteLen > MAX_TOTAL_PAYLOAD_BYTES) {
        const kb = Math.round(byteLen / 1024);
        const notice = `[image omitted: exceeds 750KB relay limit (${kb}KB)]`;
        normalized.push({ type: "text", text: notice });
        totalBytes += Buffer.byteLength(notice, "utf-8");
        continue;
      }
      normalized.push({
        type: "image",
        data: dataStr,
        mimeType: String(item.mimeType || "image/png"),
      });
      totalBytes += byteLen;
      continue;
    }

    const fallback = redactSensitiveText(JSON.stringify(item));
    const remain = Math.max(0, MAX_TOTAL_PAYLOAD_BYTES - totalBytes);
    if (remain <= 64) break;
    const { text, bytes } = truncateUtf8(fallback, Math.min(MAX_TEXT_BYTES, remain));
    normalized.push({ type: "text", text });
    totalBytes += bytes;
  }

  if (!normalized.length) {
    normalized.push({ type: "text", text: isError ? "Error: Tool returned empty error output." : "(empty result)" });
  }

  const summaryText = redactSensitiveText(
    normalized
      .map((b) => (b.type === "text" ? b.text : `[${b.type}: ${b.mimeType || "binary"}]`))
      .join("\n")
  ).slice(0, 16384);

  return { content: normalized, text: summaryText };
}
