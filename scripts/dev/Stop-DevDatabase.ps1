<#
.SYNOPSIS
  Stop the Windows-native development PostgreSQL server (fast shutdown: active sessions are disconnected).
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File scripts\dev\Stop-DevDatabase.ps1
#>
[CmdletBinding()]
param(
    [string]$PgBin,
    [string]$DataDir
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '..\Paths.ps1')
if (-not $PgBin) { $PgBin = Get-SentinelPgBin }
if (-not $DataDir) { $DataDir = Get-SentinelPgData }
$pgCtl = Join-Path $PgBin 'pg_ctl.exe'
$baseDir = Split-Path $DataDir -Parent
$proc = Start-Process -FilePath $pgCtl -ArgumentList @('-D', "`"$DataDir`"", '-m', 'fast', '-w', 'stop') -NoNewWindow -PassThru `
    -RedirectStandardOutput (Join-Path $baseDir 'pg_ctl_stop.out') -RedirectStandardError (Join-Path $baseDir 'pg_ctl_stop.err')
$null = $proc.Handle   # PS 5.1: needed for ExitCode to be available
$proc.WaitForExit()
if ($proc.ExitCode -eq 0) { Write-Host "PostgreSQL stopped." } else { Write-Host "PostgreSQL was not running or could not be stopped (exit $($proc.ExitCode))." }
