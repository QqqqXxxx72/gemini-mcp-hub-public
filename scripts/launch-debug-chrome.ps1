# Launch a dedicated Chrome/Edge instance with remote debugging port 9222 for Playwright CDP mode
param(
  [int]$Port = 9222,
  [string]$StartUrl = "about:blank"
)

$ErrorActionPreference = "Stop"

$ProfileDir = Join-Path $env:USERPROFILE ".gemini-mcp-hub\chrome-debug-profile"
if (-not (Test-Path $ProfileDir)) {
  New-Item -ItemType Directory -Path $ProfileDir -Force | Out-Null
}

$Candidates = @(
  "C:\Program Files\Google\Chrome\Application\chrome.exe",
  "C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
  "C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
  "C:\Program Files\Microsoft\Edge\Application\msedge.exe"
)

$BrowserExe = $Candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $BrowserExe) {
  throw "未找到 Chrome 或 Edge 可执行文件，请手动检查安装路径。"
}

$Args = @(
  "--remote-debugging-port=$Port",
  "--user-data-dir=`"$ProfileDir`"",
  "--no-first-run",
  "--no-default-browser-check",
  $StartUrl
)

Start-Process -FilePath $BrowserExe -ArgumentList $Args | Out-Null
Write-Host "已启动调试浏览器: $BrowserExe"
Write-Host "  CDP 端口 : http://127.0.0.1:$Port"
Write-Host "  Profile  : $ProfileDir"
Write-Host "请在打开的浏览器中完成网站登录；若需挂载该浏览器，请将 servers.json 中的 playwright 设为 enabled:false 并启用 playwright_cdp。"
