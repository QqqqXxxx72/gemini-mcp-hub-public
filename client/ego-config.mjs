// Lightweight synchronous ego-browser config detector so McpHub does not eagerly load
// client/ego-browser.mjs or client/ego-worker.mjs when ego is not configured/enabled.

export function isEgoServerConfig(srvCfg = {}) {
  return Boolean(srvCfg && typeof srvCfg === "object" && srvCfg.engine === "ego");
}
