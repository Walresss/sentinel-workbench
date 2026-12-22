<#
.SYNOPSIS
  Load a backup of Backup-DevDatabase.ps1 into a NEW database next to the current one.

.DESCRIPTION
  Never touches an existing database: it stops if the name is taken. Afterwards check it and, if it is the one you want,
  point SENTINEL_DATABASE_URL (and SENTINEL_ARTIFACT_ROOT to the `artifacts` folder of the backup) in `.env` to it.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File scripts\dev\Restore-DevDatabase.ps1 -Backup D:\sentinel-backups\sentinel-20261222-120000 -NewDatabase sentinel_restored
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Backup,
    [Parameter(Mandatory)][ValidatePattern('^[a-z][a-z0-9_]{2,50}$')][string]$NewDatabase,
    [string]$PgBin
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '..\Paths.ps1')
if (-not $PgBin) { $PgBin = Get-SentinelPgBin }
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$dump = Join-Path $Backup 'database.dump'
if (-not (Test-Path $dump)) { throw "Not a backup folder: $Backup" }
$line = Get-Content (Join-Path $repoRoot '.env') | Where-Object { $_ -like 'SENTINEL_DATABASE_URL=*' } | Select-Object -First 1
if ($line -notmatch '//(?<user>[^:]+):(?<pw>[^@]+)@(?<host>[^:/]+):(?<port>\d+)/(?<db>\w+)') { throw 'SENTINEL_DATABASE_URL in .env is not in the expected form.' }
$db = $Matches
$env:PGPASSWORD = $db.pw
try {
    & (Join-Path $PgBin 'createdb.exe') -h $db.host -p $db.port -U $db.user -T template0 -E UTF8 $NewDatabase
    if ($LASTEXITCODE -ne 0) { throw "the database '$NewDatabase' could not be created ($LASTEXITCODE); nothing was changed" }
    & (Join-Path $PgBin 'pg_restore.exe') -h $db.host -p $db.port -U $db.user -d $NewDatabase --no-owner --exit-on-error $dump
    if ($LASTEXITCODE -ne 0) { throw "pg_restore failed ($LASTEXITCODE)" }
} finally {
    Remove-Item Env:\PGPASSWORD -ErrorAction SilentlyContinue
}
Write-Host "Restored into the new database '$NewDatabase'. The current database was not touched."
