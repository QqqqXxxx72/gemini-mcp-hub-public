# GeminiMcpHub background runner for Windows Scheduled Task
$ErrorActionPreference = "Stop"

$ScriptDir = $PSScriptRoot
& (Join-Path $ScriptDir "client-daemon.ps1") -Action start
exit $LASTEXITCODE
