<#
.SYNOPSIS
  Start the Windows-native development PostgreSQL server (127.0.0.1 only). Safe to run repeatedly.
.DESCRIPTION
  pg_ctl's output is redirected to files: if it were piped, the long-running postgres processes would
  inherit the pipe and the calling shell would wait forever.
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File scripts\dev\Start-DevDatabase.ps1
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

$status = Start-Process -FilePath $pgCtl -ArgumentList @('-D', "`"$DataDir`"", 'status') -NoNewWindow -PassThru `
    -RedirectStandardOutput (Join-Path $baseDir 'pg_ctl_status.out') -RedirectStandardError (Join-Path $baseDir 'pg_ctl_status.err')
$null = $status.Handle   # PS 5.1: needed for ExitCode to be available
$status.WaitForExit()
if ($status.ExitCode -eq 0) {
    Write-Host "PostgreSQL is already running ($DataDir)."
    return
}

$logFile = Join-Path $baseDir 'postgresql.log'
$proc = Start-Process -FilePath $pgCtl -ArgumentList @('-D', "`"$DataDir`"", '-l', "`"$logFile`"", '-w', '-t', '60', 'start') `
    -NoNewWindow -PassThru -RedirectStandardOutput (Join-Path $baseDir 'pg_ctl_start.out') -RedirectStandardError (Join-Path $baseDir 'pg_ctl_start.err')
$null = $proc.Handle   # PS 5.1: needed for ExitCode to be available
$proc.WaitForExit()   # waits for pg_ctl only, not for the postgres processes it launches
if ($proc.ExitCode -ne 0) { throw "pg_ctl start failed ($($proc.ExitCode)); see $logFile" }
Write-Host "PostgreSQL started on 127.0.0.1. Log: $logFile"
