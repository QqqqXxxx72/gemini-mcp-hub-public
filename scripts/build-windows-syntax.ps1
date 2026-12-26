param(
  [Parameter(Mandatory = $true)]
  [string]$OutputDirectory,
  [switch]$ProjectTest
)

$ErrorActionPreference = "Stop"

if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
  throw "build-windows-syntax.ps1 requires Windows (Win32NT)."
}
if ([string]::IsNullOrWhiteSpace($OutputDirectory)) {
  throw "-OutputDirectory must not be empty."
}

$winDir = $env:WINDIR
if ([string]::IsNullOrWhiteSpace($winDir)) { $winDir = "C:\Windows" }
$fwDir = Join-Path $winDir "Microsoft.NET\Framework64\v4.0.30319"
$csc = Join-Path $fwDir "csc.exe"
$sysDll = Join-Path $fwDir "System.dll"
if (-not (Test-Path -LiteralPath $csc -PathType Leaf)) {
  throw "Framework64 csc.exe not found at $csc"
}
if (-not (Test-Path -LiteralPath $sysDll -PathType Leaf)) {
  throw "Framework64 System.dll not found at $sysDll"
}

$repoRoot = Split-Path -Parent $PSScriptRoot
$winSrcDir = Join-Path $repoRoot "client\windows"
$sourcePath = Join-Path $winSrcDir "GmhSyntaxCheck.cs"
if (-not (Test-Path -LiteralPath $sourcePath -PathType Leaf)) {
  throw "Source file missing: $sourcePath"
}
$extraSources = @()
$extraCscArgs = @()
$exeName = "GmhSyntaxCheck.exe"
if ($ProjectTest) {
  $projTestSrc = Join-Path $winSrcDir "GmhProjectTest.cs"
  $runnerPath = Join-Path $winSrcDir "project-test-runner.js"
  if (-not (Test-Path -LiteralPath $projTestSrc -PathType Leaf)) {
    throw "Source file missing: $projTestSrc"
  }
  if (-not (Test-Path -LiteralPath $runnerPath -PathType Leaf)) {
    throw "Embedded runner file missing: $runnerPath"
  }
  $extraSources = @($projTestSrc)
  $extraCscArgs = @("/define:GMH_PROJECT_TEST", "/resource:$runnerPath,GmhProjectTest.runner.js")
  $exeName = "GmhProjectTest.exe"
}

$outDir = [System.IO.Path]::GetFullPath($OutputDirectory).TrimEnd('\', '/')
if ($outDir.Length -le 3 -or $outDir.StartsWith('\\')) {
  throw "-OutputDirectory must be a local non-root directory path."
}

# Refuse reparse points anywhere along existing segments of -OutputDirectory
$root = [System.IO.Path]::GetPathRoot($outDir)
$cur = $root
foreach ($seg in $outDir.Substring($root.Length).Split([char[]]@('\'), [System.StringSplitOptions]::RemoveEmptyEntries)) {
  $cur = Join-Path $cur $seg
  if (Test-Path -LiteralPath $cur) {
    $item = Get-Item -LiteralPath $cur -Force
    if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
      throw "Refusing reparse point in -OutputDirectory chain: $cur"
    }
  }
}

if (Test-Path -LiteralPath $outDir) {
  if (-not (Test-Path -LiteralPath $outDir -PathType Container)) {
    throw "-OutputDirectory exists and is not a directory: $outDir"
  }
  $existing = @(Get-ChildItem -LiteralPath $outDir -Force)
  if ($existing.Count -gt 0) {
    throw "-OutputDirectory must be empty (refusing to overwrite existing files): $outDir"
  }
} else {
  New-Item -ItemType Directory -Path $outDir | Out-Null
}

$outExe = Join-Path $outDir $exeName
if (Test-Path -LiteralPath $outExe) {
  throw "Refusing to overwrite existing binary: $outExe"
}

$buildTmp = Join-Path $outDir ".build-tmp"
New-Item -ItemType Directory -Path $buildTmp | Out-Null

$prevTemp = $env:TEMP
$prevTmp = $env:TMP
try {
  $env:TEMP = $buildTmp
  $env:TMP = $buildTmp

  & $csc /noconfig /nologo /target:exe /platform:x64 /optimize+ /warnaserror+ `
    @extraCscArgs "/r:$sysDll" "/out:$outExe" $sourcePath @extraSources
  if ($LASTEXITCODE -ne 0) {
    throw "csc.exe failed with exit code $LASTEXITCODE"
  }
} finally {
  $env:TEMP = $prevTemp
  $env:TMP = $prevTmp
  if (Test-Path -LiteralPath $buildTmp) {
    Remove-Item -LiteralPath $buildTmp -Recurse -Force
  }
}

if (-not (Test-Path -LiteralPath $outExe -PathType Leaf)) {
  throw "Expected output binary was not produced: $outExe"
}
$sha = $null
$stream = $null
try {
  $sha = [System.Security.Cryptography.SHA256]::Create()
  $stream = [System.IO.File]::OpenRead($outExe)
  $hashBytes = $sha.ComputeHash($stream)
  $hash = [System.BitConverter]::ToString($hashBytes).Replace("-", "").ToLowerInvariant()
} finally {
  if ($null -ne $stream) { $stream.Dispose() }
  if ($null -ne $sha) { $sha.Dispose() }
}
Write-Output "OUTPUT=$outExe"
Write-Output "SHA256=$hash"
