<#
.SYNOPSIS
  Copy the Sentinel database and the stored files to a new folder.

.DESCRIPTION
  Reads the connection like the application: environment variables first, then the repository-root `.env`. Writes a new folder <Target>\sentinel-<time> with
    database.dump   everything in the database (pg_dump, custom format), including the audit log and password hashes
    artifacts\      the stored files the database points to
  The folder is closed to other accounts. Stop the worker first, so that no file is added in between.
  Not included: `.env`, stored provider credentials (another machine could not decrypt them) and PostgreSQL's passwords.
  Prove a backup with Restore-DevDatabase.ps1.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File scripts\dev\Backup-DevDatabase.ps1 -Target D:\sentinel-backups
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Target,
    [string]$PgBin
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '..\Paths.ps1')
if (-not $PgBin) { $PgBin = Get-SentinelPgBin }
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$settings = @{}
Get-Content (Join-Path $repoRoot '.env') | Where-Object { $_ -match '^(SENTINEL_\w+)=(.*)$' } | ForEach-Object { $settings[$Matches[1]] = $Matches[2].Trim() }
foreach ($name in 'SENTINEL_DATABASE_URL', 'SENTINEL_ARTIFACT_ROOT') {
    $value = [Environment]::GetEnvironmentVariable($name)
    if ($value) { $settings[$name] = $value }
}
if ($settings['SENTINEL_DATABASE_URL'] -notmatch '//(?<user>[^:]+):(?<pw>[^@]+)@(?<host>[^:/]+):(?<port>\d+)/(?<db>\w+)') { throw 'SENTINEL_DATABASE_URL is not in the expected form.' }
$db = $Matches
$folder = Join-Path $Target ('sentinel-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
if (Test-Path $folder) { throw "Folder exists: $folder" }
New-Item -ItemType Directory $folder | Out-Null
& icacls $folder /inheritance:r /grant:r "$($env:USERNAME):(OI)(CI)F" | Out-Null

$env:PGPASSWORD = $db.pw   # never on a command line
try {
    & (Join-Path $PgBin 'pg_dump.exe') -h $db.host -p $db.port -U $db.user -d $db.db -Fc -f (Join-Path $folder 'database.dump')
    if ($LASTEXITCODE -ne 0) { throw "pg_dump failed ($LASTEXITCODE)" }
} finally {
    Remove-Item Env:\PGPASSWORD -ErrorAction SilentlyContinue
}
$artifacts = $settings['SENTINEL_ARTIFACT_ROOT']
New-Item -ItemType Directory (Join-Path $folder 'artifacts') | Out-Null
if ($artifacts -and (Test-Path $artifacts)) {
    & robocopy $artifacts (Join-Path $folder 'artifacts') /E /NFL /NDL /NJH /NJS /NP | Out-Null
    if ($LASTEXITCODE -ge 8) { throw "copying the stored files failed ($LASTEXITCODE)" }
}
Write-Host "Backup written: $folder"
exit 0
