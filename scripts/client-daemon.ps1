# GeminiMcpHub silent background daemon controller (Windows)
# Supports: start | stop | restart | toggle | status | logs [-Follow] [-Lines N]
param(
  [ValidateSet("start", "stop", "restart", "toggle", "status", "logs")]
  [string]$Action = "status",
  [switch]$Follow,
  [int]$Lines = 60
)

$ErrorActionPreference = "Stop"

$RootDir = Split-Path -Parent $PSScriptRoot
$ClientEntry = Join-Path $RootDir "client\index.mjs"
$StateDir = Join-Path $env:USERPROFILE ".gemini-mcp-hub"
$ConfigFile = Join-Path $StateDir "config.json"
$PidFile = Join-Path $StateDir "client.pid"
$LogFile = Join-Path $StateDir "client.log"

function Get-ControlPipeName {
  $FullState = [System.IO.Path]::GetFullPath($StateDir).TrimEnd('\', '/').ToLowerInvariant()
  $Sha = [System.Security.Cryptography.SHA256]::Create()
  try {
    $Bytes = [System.Text.Encoding]::UTF8.GetBytes($FullState)
    $HashBytes = $Sha.ComputeHash($Bytes)
    $Hex = ([System.BitConverter]::ToString($HashBytes) -replace '-', '').ToLowerInvariant().Substring(0, 12)
    return "gemini-mcp-hub-$Hex"
  } finally {
    $Sha.Dispose()
  }
}

function Invoke-ControlPipe([string]$CmdJson, [int]$TimeoutMs = 500) {
  $PipeName = Get-ControlPipeName
  $Pipe = $null
  try {
    $Pipe = New-Object System.IO.Pipes.NamedPipeClientStream(".", $PipeName, [System.IO.Pipes.PipeDirection]::InOut)
    $Pipe.Connect($TimeoutMs)
    $Writer = New-Object System.IO.StreamWriter($Pipe, [System.Text.UTF8Encoding]::new($false), 1024, $true)
    $Writer.AutoFlush = $true
    $Writer.WriteLine($CmdJson)
    $Reader = New-Object System.IO.StreamReader($Pipe, [System.Text.UTF8Encoding]::new($false), $false, 1024, $true)
    $Line = $Reader.ReadLine()
    if ([string]::IsNullOrWhiteSpace($Line)) { return $null }
    return ($Line | ConvertFrom-Json)
  } catch {
    return $null
  } finally {
    if ($Pipe) { $Pipe.Dispose() }
  }
}

function Get-GeminiMcpHubProcesses {
  $EntryPattern = [regex]::Escape($ClientEntry)
  $Procs = @(Get-CimInstance Win32_Process -Filter "Name = 'node.exe'" -ErrorAction SilentlyContinue |
    Where-Object {
      $cmd = [string]$_.CommandLine
      $cmd -match $EntryPattern
    })
  return $Procs
}

function Remove-StalePidFile {
  if (Test-Path $PidFile) {
    Remove-Item -Path $PidFile -Force -ErrorAction SilentlyContinue
  }
}

function Start-Daemon {
  if (-not (Test-Path $StateDir)) {
    New-Item -ItemType Directory -Path $StateDir -Force | Out-Null
  }

  $Running = @(Get-GeminiMcpHubProcesses)
  if ($Running.Count -gt 0) {
    $Pids = ($Running | ForEach-Object { $_.ProcessId }) -join ", "
    Set-Content -Path $PidFile -Value $Running[0].ProcessId -Encoding ASCII -Force
    Write-Output "GeminiMcpHub daemon is already running (PID: $Pids)."
    Write-Output "Log file: $LogFile"
    return
  }

  if (-not (Test-Path $ConfigFile)) {
    Write-Output "Missing config file: $ConfigFile"
    Write-Output "Run interactive setup once first, e.g.:"
    Write-Output "  node client/index.mjs"
    exit 1
  }

  $NodeCmd = Get-Command node -ErrorAction Stop
  $NodeExe = $NodeCmd.Source
  $ArgList = @(
    "--max-semi-space-size=2",
    "--v8-pool-size=1",
    "--max-old-space-size=96"
  )
  try {
    & $NodeExe -e "process.exit(process.allowedNodeEnvironmentFlags.has('--use-system-ca') ? 0 : 1)" *> $null
    if ($LASTEXITCODE -eq 0) {
      $ArgList += "--use-system-ca"
    }
  } catch {}
  $ArgList += @(
    "`"$ClientEntry`"",
    "--log-file",
    "`"$LogFile`""
  )

  $Proc = Start-Process `
    -FilePath $NodeExe `
    -ArgumentList $ArgList `
    -WorkingDirectory $RootDir `
    -WindowStyle Hidden `
    -PassThru

  Start-Sleep -Milliseconds 700
  if ($Proc.HasExited) {
    Remove-StalePidFile
    Write-Output "GeminiMcpHub daemon failed to stay running (exit code: $($Proc.ExitCode))."
    if (Test-Path $LogFile) {
      Write-Output "Recent logs from ${LogFile}:"
      Get-Content -Path $LogFile -Tail 15
    }
    exit 1
  }

  Set-Content -Path $PidFile -Value $Proc.Id -Encoding ASCII -Force
  Write-Output "GeminiMcpHub daemon started silently in background (PID: $($Proc.Id))."
  Write-Output "Log file: $LogFile"
  Write-Output "Closing this terminal will NOT stop the client."
}

function Stop-Daemon {
  $PipeResp = Invoke-ControlPipe '{"cmd":"stop"}'
  if ($PipeResp -and $PipeResp.ok) {
    for ($i = 0; $i -lt 10; $i++) {
      Start-Sleep -Milliseconds 150
      if (@(Get-GeminiMcpHubProcesses).Count -eq 0) {
        Remove-StalePidFile
        Write-Output "GeminiMcpHub daemon stopped gracefully via control pipe."
        return
      }
    }
  }

  $Running = @(Get-GeminiMcpHubProcesses)
  if ($Running.Count -eq 0) {
    Remove-StalePidFile
    Write-Output "GeminiMcpHub daemon is already stopped."
    return
  }

  $StoppedPids = @()
  foreach ($Proc in $Running) {
    try {
      & taskkill /PID $Proc.ProcessId /T /F 2>$null | Out-Null
      if ($LASTEXITCODE -ne 0) {
        Stop-Process -Id $Proc.ProcessId -Force -ErrorAction SilentlyContinue
      }
      $StoppedPids += $Proc.ProcessId
    } catch {
      try {
        Stop-Process -Id $Proc.ProcessId -Force -ErrorAction SilentlyContinue
        $StoppedPids += $Proc.ProcessId
      } catch {}
    }
  }

  Start-Sleep -Milliseconds 300
  Remove-StalePidFile
  Write-Output "GeminiMcpHub daemon stopped (PID(s): $($StoppedPids -join ', '))."
}

function Show-Status {
  $PipeResp = Invoke-ControlPipe '{"cmd":"status"}'
  if ($PipeResp -and $PipeResp.ok) {
    Write-Output "Status : RUNNING (PID: $($PipeResp.pid), pipe)"
    Write-Output "Device : $($PipeResp.deviceId) ($($PipeResp.name))"
    Write-Output "Mode   : $($PipeResp.mode) | Connected: $($PipeResp.connected) | Tools: $($PipeResp.toolsCount)"
  } else {
    $Running = @(Get-GeminiMcpHubProcesses)
    if ($Running.Count -gt 0) {
      $Pids = ($Running | ForEach-Object { $_.ProcessId }) -join ", "
      Write-Output "Status : RUNNING (PID: $Pids)"
      if ($Running[0].CreationDate) {
        Write-Output "Started: $($Running[0].CreationDate)"
      }
    } else {
      Write-Output "Status : STOPPED"
    }
  }

  if (Test-Path $ConfigFile) {
    Write-Output "Config : $ConfigFile"
  } else {
    Write-Output "Config : NOT CONFIGURED ($ConfigFile)"
  }

  if (Test-Path $LogFile) {
    $LogInfo = Get-Item $LogFile
    $SizeKB = [math]::Round($LogInfo.Length / 1KB, 1)
    Write-Output "Log    : $LogFile ($SizeKB KB)"
  } else {
    Write-Output "Log    : $LogFile (not created yet)"
  }

  try {
    $Task = Get-ScheduledTask -TaskName "GeminiMcpHubClient" -ErrorAction SilentlyContinue
    if ($Task) {
      Write-Output "Autostart Task: Registered ($($Task.State))"
    } else {
      Write-Output "Autostart Task: Not registered"
    }
  } catch {
    Write-Output "Autostart Task: Unknown"
  }
}

function Show-Logs {
  if (-not (Test-Path $LogFile)) {
    Write-Output "Log file does not exist yet: $LogFile"
    return
  }
  if ($Follow) {
    Get-Content -Path $LogFile -Tail $Lines -Wait
  } else {
    Get-Content -Path $LogFile -Tail $Lines
  }
}

switch ($Action) {
  "start"   { Start-Daemon }
  "stop"    { Stop-Daemon }
  "restart" { Stop-Daemon; Start-Sleep -Milliseconds 200; Start-Daemon }
  "toggle"  {
    if (@(Get-GeminiMcpHubProcesses).Count -gt 0) {
      Stop-Daemon
    } else {
      Start-Daemon
    }
  }
  "status"  { Show-Status }
  "logs"    { Show-Logs }
}
