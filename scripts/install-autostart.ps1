# Register Windows Scheduled Task 'GeminiMcpHubClient' to start silently at user logon
param(
  [switch]$StartNow
)

$ErrorActionPreference = "Stop"
$TaskName = "GeminiMcpHubClient"
$RunnerScript = Join-Path $PSScriptRoot "run-background.ps1"

if (-not (Test-Path $RunnerScript)) {
  throw "Runner script not found: $RunnerScript"
}

$CfgPath = Join-Path $env:USERPROFILE ".gemini-mcp-hub\config.json"
if (-not (Test-Path $CfgPath)) {
  Write-Warning "Config file not found yet. Please run 'node client/index.mjs --url ... --token ...' interactively once before relying on autostart."
}

$ArgList = "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$RunnerScript`""
$Action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument $ArgList -WorkingDirectory (Split-Path -Parent $PSScriptRoot)
$Trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
$Settings = New-ScheduledTaskSettingsSet `
  -AllowStartIfOnBatteries `
  -DontStopIfGoingOnBatteries `
  -StartWhenAvailable `
  -ExecutionTimeLimit (New-TimeSpan -Seconds 0) `
  -RestartCount 3 `
  -RestartInterval (New-TimeSpan -Minutes 1) `
  -Hidden
$Principal = New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive -RunLevel Limited

Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Settings $Settings -Principal $Principal -Description "GeminiMcpHub local WSS client background service" -Force | Out-Null
Write-Host "Registered Scheduled Task '$TaskName' (runs hidden on logon; logs at $env:USERPROFILE\.gemini-mcp-hub\client.log)."

if ($StartNow) {
  Start-ScheduledTask -TaskName $TaskName
  Write-Host "Started Scheduled Task '$TaskName'."
}
