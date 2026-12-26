// Interactive first-run prompt helpers with zero-echo raw-mode secret entry.
// Avoids readline history, terminal echo, logging, and secret fragments in errors.

import os from "node:os";
import { StringDecoder } from "node:string_decoder";

const MAX_SECRET_LENGTH = 8192;

function makeCodedError(message, code, name = "Error") {
  const err = new Error(message);
  err.code = code;
  if (name !== "Error") err.name = name;
  return err;
}

function assertInteractiveTty(input, contextLabel) {
  if (!input || !input.isTTY || typeof input.setRawMode !== "function") {
    throw makeCodedError(
      `${contextLabel}需要支持无回显的交互式终端 (TTY)。非交互环境请使用受保护的本机配置，避免在命令行中传递令牌。`,
      "ERR_SECRET_INPUT_NOT_TTY"
    );
  }
}

function writeSafe(output, text) {
  if (!output || typeof output.write !== "function" || output.destroyed || output.writableEnded) {
    return;
  }
  try {
    output.write(text);
  } catch {
    // Ignore output errors during cleanup/prompt termination.
  }
}

export function readSecret(prompt, { input = process.stdin, output = process.stdout, signal = null } = {}) {
  try {
    assertInteractiveTty(input, "CLIENT_TOKEN 交互输入");
  } catch (err) {
    return Promise.reject(err);
  }
  if (signal?.aborted) {
    return Promise.reject(makeCodedError("已取消输入 CLIENT_TOKEN", "ABORT_ERR", "AbortError"));
  }
  if (input.destroyed || input.readableEnded) {
    return Promise.reject(makeCodedError("输入已结束 (EOF)，未获取 CLIENT_TOKEN", "ERR_SECRET_INPUT_EOF"));
  }

  return new Promise((resolve, reject) => {
    let settled = false;
    let rawModeEnabled = false;
    let resumed = false;
    const hadRawMode = Boolean(input.isRaw);
    const wasPaused = typeof input.isPaused === "function" ? input.isPaused() : true;
    const chars = [];
    const decoder = new StringDecoder("utf8");
    let escState = "normal"; // "normal" | "esc" | "csi" | "ss3"
    let csiParams = "";
    let inBracketedPaste = false;
    let pasteSawNewline = false;

    const clearSensitiveState = () => {
      chars.fill("");
      chars.length = 0;
      escState = "normal";
      csiParams = "";
      inBracketedPaste = false;
      pasteSawNewline = false;
    };

    const cleanup = () => {
      input.removeListener?.("data", onSecretData);
      input.removeListener?.("end", onEnd);
      input.removeListener?.("close", onClose);
      input.removeListener?.("error", onError);
      if (signal) {
        signal.removeEventListener("abort", onAbort);
      }
      clearSensitiveState();
      let restoreError = null;
      if (rawModeEnabled) {
        rawModeEnabled = false;
        try {
          input.setRawMode(hadRawMode);
        } catch (err) {
          restoreError = err;
        }
      }
      if (resumed && wasPaused && typeof input.pause === "function") {
        resumed = false;
        try {
          input.pause();
        } catch (err) {
          if (!restoreError) restoreError = err;
        }
      }
      return restoreError;
    };

    const finishResolve = (value, trailingNewline = true) => {
      if (settled) return;
      settled = true;
      const restoreError = cleanup();
      if (trailingNewline) writeSafe(output, "\n");
      if (restoreError) {
        reject(restoreError);
        return;
      }
      resolve(value);
    };

    const finishReject = (err, trailingNewline = true) => {
      if (settled) return;
      settled = true;
      cleanup();
      if (trailingNewline) writeSafe(output, "\n");
      reject(err);
    };

    const onAbort = () => {
      finishReject(makeCodedError("已取消输入 CLIENT_TOKEN", "ABORT_ERR", "AbortError"), true);
    };

    const onEnd = () => {
      finishReject(makeCodedError("输入已结束 (EOF)，未获取 CLIENT_TOKEN", "ERR_SECRET_INPUT_EOF"), true);
    };

    const onClose = () => {
      finishReject(makeCodedError("输入已结束 (EOF)，未获取 CLIENT_TOKEN", "ERR_SECRET_INPUT_EOF"), true);
    };

    const onError = (err) => {
      finishReject(err || new Error("读取 CLIENT_TOKEN 时发生输入错误"), true);
    };

    const onSecretData = (chunk) => {
      if (settled) return;
      let text;
      try {
        if (typeof chunk === "string") {
          text = chunk;
        } else if (chunk instanceof Uint8Array || Buffer.isBuffer(chunk)) {
          text = decoder.write(chunk);
        } else {
          throw new TypeError("不支持的输入块类型");
        }
      } catch (err) {
        finishReject(err, true);
        return;
      }

      try {
        for (const ch of text) {
          if (ch === "\x03") {
            finishReject(makeCodedError("已取消输入 CLIENT_TOKEN", "ABORT_ERR", "AbortError"), true);
            return;
          }
          if (ch === "\x04") {
            finishReject(makeCodedError("输入已结束 (EOF)，未获取 CLIENT_TOKEN", "ERR_SECRET_INPUT_EOF"), true);
            return;
          }

          if (escState === "esc") {
            if (ch === "[") {
              escState = "csi";
              csiParams = "";
              continue;
            }
            if (ch === "O") {
              escState = "ss3";
              continue;
            }
            if (ch === "\x1b") {
              continue;
            }
            escState = "normal";
            if (ch !== "\r" && ch !== "\n") {
              continue;
            }
          } else if (escState === "csi") {
            const code = ch.codePointAt(0);
            if (code >= 0x20 && code <= 0x3f && csiParams.length < 32) {
              csiParams += ch;
              continue;
            }
            if (code >= 0x40 && code <= 0x7e) {
              const params = csiParams;
              escState = "normal";
              csiParams = "";
              if (params === "200" && ch === "~") {
                inBracketedPaste = true;
                pasteSawNewline = false;
              } else if (params === "201" && ch === "~") {
                inBracketedPaste = false;
                pasteSawNewline = false;
              }
              continue;
            }
            escState = "normal";
            csiParams = "";
            if (ch !== "\r" && ch !== "\n") {
              continue;
            }
          } else if (escState === "ss3") {
            escState = "normal";
            continue;
          } else if (ch === "\x1b") {
            escState = "esc";
            continue;
          }

          if (inBracketedPaste) {
            if (ch === "\r" || ch === "\n") {
              pasteSawNewline = true;
              continue;
            }
            const code = ch.codePointAt(0);
            if (code < 0x20 || code === 0x7f || (code >= 0x80 && code <= 0x9f)) {
              continue;
            }
            if (pasteSawNewline) {
              if (!/\s/.test(ch)) {
                finishReject(
                  makeCodedError("检测到多行粘贴内容，已拒绝接受 CLIENT_TOKEN（请仅粘贴单行凭据）", "ERR_SECRET_INPUT_MULTILINE"),
                  true
                );
                return;
              }
              continue;
            }
            if (chars.length >= MAX_SECRET_LENGTH) {
              finishReject(makeCodedError("CLIENT_TOKEN 输入过长，已拒绝接受", "ERR_SECRET_INPUT_TOO_LONG"), true);
              return;
            }
            chars.push(ch);
            continue;
          }

          if (ch === "\r" || ch === "\n") {
            const value = chars.join("");
            finishResolve(value, true);
            return;
          }
          if (ch === "\x7f" || ch === "\x08") {
            if (chars.length > 0) chars.pop();
            continue;
          }
          if (ch === "\x15") {
            chars.fill("");
            chars.length = 0;
            continue;
          }
          const code = ch.codePointAt(0);
          if (code < 0x20 || (code >= 0x80 && code <= 0x9f)) {
            continue;
          }
          if (chars.length >= MAX_SECRET_LENGTH) {
            finishReject(makeCodedError("CLIENT_TOKEN 输入过长，已拒绝接受", "ERR_SECRET_INPUT_TOO_LONG"), true);
            return;
          }
          chars.push(ch);
        }
      } catch (err) {
        finishReject(err, true);
      }
    };

    try {
      input.setRawMode(true);
      rawModeEnabled = true;
      input.on("data", onSecretData);
      input.once("end", onEnd);
      input.once("close", onClose);
      input.once("error", onError);
      if (signal) {
        signal.addEventListener("abort", onAbort, { once: true });
      }
      if (output && typeof output.write === "function" && !output.destroyed && !output.writableEnded) {
        output.write(prompt);
      }
      if (typeof input.resume === "function") {
        resumed = true;
        input.resume();
      }
    } catch (err) {
      finishReject(err, false);
    }
  });
}

export async function promptFirstRunConfig({
  input = process.stdin,
  output = process.stdout,
  defaultName = os.hostname(),
  defaultWorkspace = "",
  signal = null,
} = {}) {
  assertInteractiveTty(input, "首次无参数交互注册");

  const readline = await import("node:readline/promises");
  const askNonSecret = async (fn) => {
    const rl = readline.createInterface({
      input,
      output,
      terminal: true,
      historySize: 0,
    });
    try {
      return await fn(rl);
    } finally {
      rl.close();
    }
  };

  const qOpts = signal ? { signal } : undefined;
  const url = (
    await askNonSecret((rl) =>
      rl.question("请输入 Worker 网关地址 (例如 http://127.0.0.1:8787 或 https://xxx.workers.dev): ", qOpts)
    )
  ).trim();
  if (!url) {
    throw makeCodedError("Worker 网关地址不能为空，已取消注册", "ERR_EMPTY_SERVER_URL");
  }
  const endpoint = URL.parse(url);
  const local = endpoint?.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(endpoint.hostname);
  if (!endpoint || (!local && endpoint.protocol !== "https:") ||
      endpoint.username || endpoint.password || endpoint.search || endpoint.hash) {
    throw makeCodedError("请输入 HTTPS 网关地址或本机回环地址，勿附带凭据、查询参数或片段。", "ERR_INVALID_SERVER_URL");
  }

  const rawToken = await readSecret("请输入 CLIENT_TOKEN: ", { input, output, signal });
  const token = rawToken.trim();
  if (!token) {
    throw makeCodedError("CLIENT_TOKEN 不能为空，已取消注册", "ERR_EMPTY_CLIENT_TOKEN");
  }

  const { name, workspace } = await askNonSecret(async (rl) => {
    const nameAns = (await rl.question(`设备名称 (默认 ${defaultName}): `, qOpts)).trim() || defaultName;
    const wsAns = (await rl.question(`默认工作区目录 (默认 ${defaultWorkspace}): `, qOpts)).trim() || defaultWorkspace;
    return { name: nameAns, workspace: wsAns };
  });

  return { url, token, name, workspace };
}
