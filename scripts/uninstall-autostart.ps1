# Unregister Windows Scheduled Task 'GeminiMcpHubClient'
$ErrorActionPreference = "Stop"
$TaskName = "GeminiMcpHubClient"

$Existing = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
if ($null -eq $Existing) {
  Write-Host "Scheduled Task '$TaskName' is not installed."
  exit 0
}

Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
Write-Host "Unregistered Scheduled Task '$TaskName'."
