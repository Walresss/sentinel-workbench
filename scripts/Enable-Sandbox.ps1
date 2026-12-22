<#
.SYNOPSIS
  Turn on the Windows sandbox for Slither and Foundry, check it, and show a demo.

.DESCRIPTION
  1. fetches the pinned tools (about 165 MB: Python, Slither, solc, Foundry) and compares every file with config\toolchain.lock.yaml
  2. writes three settings into `.env`; a copy of the old file is kept as `.env.before-sandbox`
  3. lets a program inside the sandbox try to get out, then runs Slither and Foundry on demonstration contracts of this project
  Safe to run again. To turn the sandbox off, set SENTINEL_SANDBOX_RUNTIME=disabled and take "exec" out of the queues.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File scripts\Enable-Sandbox.ps1
#>
[CmdletBinding()]
param(
    [string]$Downloads   # a folder with the tool files from an earlier run
)
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
. (Join-Path $PSScriptRoot 'Paths.ps1')
$python = Join-Path $repo 'backend\.venv\Scripts\python.exe'
$envFile = Join-Path $repo '.env'
if (-not (Test-Path $envFile) -or -not (Test-Path $python)) {
    Write-Host 'Sentinel is not installed on this computer yet. Run Install.cmd first.' -ForegroundColor Red
    exit 1
}
$settings = [ordered]@{
    SENTINEL_SANDBOX_RUNTIME = 'appcontainer'
    SENTINEL_SANDBOX_DIR     = Join-Path (Get-SentinelHome) 'sandbox'
    SENTINEL_WORKER_QUEUES   = '["core","ingest","ai","maintenance","exec"]'
}
foreach ($name in $settings.Keys) { [Environment]::SetEnvironmentVariable($name, $settings[$name], 'Process') }

$options = @('-m', 'sentinel.cli', 'sandbox-install')
if ($Downloads) { $options += '--downloads', $Downloads }
Push-Location $repo
try {
    & $python @options
    if ($LASTEXITCODE -ne 0) { exit 1 }
    Write-Host ''
    & $python -m sentinel.cli demo
    if ($LASTEXITCODE -ne 0) { Write-Host 'The sandbox stays off.' -ForegroundColor Red; exit 1 }
} finally { Pop-Location }

# Only after everything above worked.
$lines = [IO.File]::ReadAllLines($envFile)
$kept = @($lines | Where-Object { $settings.Keys -notcontains ($_ -split '=', 2)[0].Trim() })
$new = $kept + @($settings.Keys | ForEach-Object { "$_=$($settings[$_])" })
if (($lines -join "`n") -ne ($new -join "`n")) {
    $copy = "$envFile.before-sandbox"
    if (-not (Test-Path $copy)) {
        Copy-Item $envFile $copy
        & icacls $copy /inheritance:r /grant:r "$($env:USERNAME):(R,W)" | Out-Null   # it holds the database password
    }
    [IO.File]::WriteAllLines($envFile, $new)
}
Write-Host ''
Write-Host 'The sandbox is on. Restart Sentinel if it is running.' -ForegroundColor Green
