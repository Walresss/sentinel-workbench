<#
.SYNOPSIS
  Where Sentinel keeps its data on this computer. Loaded by the other scripts; does nothing by itself.

.DESCRIPTION
  The data folder holds the database, stored files, encrypted provider credentials, backups and logs. It is, in this order:
    1. the environment variable SENTINEL_HOME
    2. the folder that Install-Sentinel.ps1 wrote into `.sentinel-home` (git-ignored)
    3. %LOCALAPPDATA%\Sentinel
#>
function Get-SentinelHome {
    if ($env:SENTINEL_HOME) { return $env:SENTINEL_HOME }
    $note = Join-Path $PSScriptRoot '..\.sentinel-home'
    if (Test-Path $note) { return (Get-Content $note -Encoding UTF8 -TotalCount 1).Trim() }
    return Join-Path $env:LOCALAPPDATA 'Sentinel'
}

function Get-SentinelPgBin {
    if ($env:SENTINEL_PG_BIN) { return $env:SENTINEL_PG_BIN }
    return Join-Path (Get-SentinelHome) 'postgresql\pgsql\bin'
}

function Get-SentinelPgData {
    if ($env:SENTINEL_PG_DATA) { return $env:SENTINEL_PG_DATA }
    return Join-Path (Get-SentinelHome) 'pgdata'
}
