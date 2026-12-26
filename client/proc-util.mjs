// Minimal process & sanitized environment helpers (lazy-safe for idle McpHub memory budget).

import { spawn } from "node:child_process";

const SENSITIVE_ENV_KEY_RE =
  /(?:^|_)(?:TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|CLIENT_?KEY|AUTH|CREDENTIAL|CREDENTIALS|COOKIE|BEARER|PAT|CONNECTION_?STRING)(?:$|_)/i;
const SENSITIVE_ENV_PREFIX_RE =
  /^(?:AWS_SECRET|AWS_SESSION_TOKEN|CLOUDFLARE_API|OPENAI_API|ANTHROPIC_API|GEMINI_API|GOOGLE_API|GITHUB_TOKEN|GH_TOKEN|NPM_TOKEN|DOCKER_AUTH|AZURE_CLIENT_SECRET|DATABASE_URL|REDIS_URL)/i;

export function buildSafeChildEnv(baseEnv = process.env) {
  const clean = {};
  for (const [k, v] of Object.entries(baseEnv || {})) {
    if (v === undefined) continue;
    if (SENSITIVE_ENV_KEY_RE.test(k) || SENSITIVE_ENV_PREFIX_RE.test(k)) continue;
    clean[k] = v;
  }
  if (!clean.PYTHONIOENCODING) clean.PYTHONIOENCODING = "utf-8";
  return clean;
}

export function killProcessTree(child) {
  const pid = child.pid;
  if (process.platform === "win32") {
    if (pid) {
      const k = spawn("taskkill", ["/PID", String(pid), "/T", "/F"], { windowsHide: true, stdio: "ignore" });
      k.on("error", () => {
        try {
          child.kill();
        } catch {}
      });
      k.on("close", (code) => {
        if (code !== 0) {
          try {
            child.kill();
          } catch {}
        }
      });
    } else {
      try {
        child.kill();
      } catch {}
    }
    return;
  }
  if (pid) {
    try {
      process.kill(-pid, "SIGKILL");
      return;
    } catch {}
  }
  try {
    child.kill("SIGKILL");
  } catch {}
}
