// Zero-JS OAuth 2.1 authorization sheet rendered by the Worker (CSP script-src 'none').

import { escHtml, renderApertureEmblem } from "./ui-styles.mjs";

const OAUTH_EMBLEM_SVG = renderApertureEmblem(42);

function renderOAuthShell(title, innerHtml) {
  return (
    `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"/>` +
    `<meta name="viewport" content="width=device-width,initial-scale=1"/>` +
    `<meta name="color-scheme" content="dark"/><link rel="icon" type="image/svg+xml" sizes="any" href="/favicon.ico?v=ice-2"/>` +
    `<title>${title}</title><link rel="stylesheet" href="/oauth.css"/></head><body>` +
    `<main class="sheet specular-frame"><div class="sheet-head">${OAUTH_EMBLEM_SVG}<span class="sheet-brand">GeminiMcpHub</span></div>` +
    `${innerHtml}</main></body></html>`
  );
}

export function renderOAuthPage({
  clientId = "",
  deviceId = "",
  redirectUri = "",
  state = "",
  codeChallenge = "",
  codeChallengeMethod = "S256",
  scope = "mcp:tools mcp:resources",
  error = "",
  fatalError = "",
  popupWarning = false,
}) {
  if (fatalError) {
    return renderOAuthShell(
      "OAuth 授权请求无效 - GeminiMcpHub",
      `<h1><span class="accent-mint">授权请求</span>无效</h1>` +
        `<div class="err-banner" role="alert">错误：${escHtml(fatalError)}</div>` +
        `<p class="lead">请核对客户端注册的 client_id、redirect_uri 以及 PKCE S256 参数后重新发起连接。</p>`
    );
  }

  const deviceFieldHtml = deviceId
    ? `<input type="hidden" name="device_id" value="${escHtml(deviceId)}"/>`
    : `<div class="field"><label for="device_id">目标设备 ID</label>` +
      `<input id="device_id" name="device_id" type="text" required spellcheck="false" autocorrect="off" autocapitalize="off" enterkeyhint="next" placeholder="输入客户端显示的 Device ID，例如 dev_xxxx"/></div>`;

  const popupWarnHtml = popupWarning
    ? `<div class="warn-banner"><span role="status">提示：检测到当前授权页脱离了原页面上下文打开（常见于浏览器拦截弹窗或扩展剥离了来源）。若授权跳转后仍提示关联失败，请在地址栏允许 <code>gemini.google.com</code> 弹出式窗口后重试。</span></div>`
    : "";

  const formHtml =
    `<form method="POST" action="/oauth/authorize">` +
    `<h1><span class="accent-mint">授权访问</span>设备</h1>` +
    `<p class="lead">确认允许以下 MCP 客户端通过网关访问你的工作区，请输入 2 分钟一次性配对码（XXXX-XXXX）、设备 gatewayToken 或管理员密码。</p>` +
    `<div class="meta-table">` +
    `<div class="meta-row"><span class="meta-k">目标设备</span><span class="meta-v">${deviceId ? escHtml(deviceId) : "请在下方填写 Device ID"}</span></div>` +
    `<div class="meta-row"><span class="meta-k">客户端 ID</span><span class="meta-v">${escHtml(clientId)}</span></div>` +
    `<div class="meta-row"><span class="meta-k">回调地址</span><span class="meta-v">${escHtml(redirectUri)}</span></div></div>` +
    popupWarnHtml +
    (error ? `<div class="err-banner" role="alert">错误：${escHtml(error)}</div>` : "") +
    `<input type="hidden" name="client_id" value="${escHtml(clientId)}"/>` +
    `<input type="hidden" name="redirect_uri" value="${escHtml(redirectUri)}"/>` +
    `<input type="hidden" name="state" value="${escHtml(state)}"/>` +
    `<input type="hidden" name="code_challenge" value="${escHtml(codeChallenge)}"/>` +
    `<input type="hidden" name="code_challenge_method" value="${escHtml(codeChallengeMethod)}"/>` +
    `<input type="hidden" name="scope" value="${escHtml(scope)}"/>` +
    deviceFieldHtml +
    `<div class="field"><label for="secret">2 分钟配对码 / gatewayToken / 管理员密码</label>` +
    `<input id="secret" name="secret" type="password" autocomplete="current-password" required enterkeyhint="done" ${deviceId ? "autofocus" : ""} placeholder="输入 XXXX-XXXX 配对码或凭据"/></div>` +
    `<div class="actions"><button type="submit" name="decision" value="approve">授权连接</button>` +
    `<button type="submit" name="decision" value="deny" formnovalidate class="sec">拒绝</button></div></form>`;

  return renderOAuthShell(
    `授权连接设备${deviceId ? ` ${escHtml(deviceId)}` : ""} - GeminiMcpHub`,
    formHtml
  );
}
