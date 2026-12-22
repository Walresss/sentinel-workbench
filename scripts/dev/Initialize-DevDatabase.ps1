<#
.SYNOPSIS
  One-time setup of the Windows-native development PostgreSQL cluster (ADR-034).

.DESCRIPTION
  Uses the portable EDB PostgreSQL binaries (no installer, no Windows service, no admin rights).
  - initdb with scram-sha-256 authentication and a random superuser password (stored in a file
    readable only by the current user, outside the repository)
  - server listens on 127.0.0.1 only
  - creates the application role (LOGIN, CREATEDB for test databases) and the `sentinel` database
  - writes the repository-root `.env` (git-ignored) with SENTINEL_DATABASE_URL if `.env` does not exist
  Idempotent: an existing data directory, role, database or .env is left unchanged.
  Passwords are never printed.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File scripts\dev\Initialize-DevDatabase.ps1
#>
[CmdletBinding()]
param(
    [string]$PgBin,
    [string]$DataDir,
    [string]$SecretsDir,
    [int]$Port = 5432,
    [int]$ApiPort = 8000,
    [string]$ArtifactRoot,
    [string]$ProviderSecretsDir,
    [string]$AppRole = 'sentinel_app',
    [string]$AppDatabase = 'sentinel'
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '..\Paths.ps1')
if (-not $PgBin) { $PgBin = Get-SentinelPgBin }
if (-not $DataDir) { $DataDir = Get-SentinelPgData }
$base = Split-Path $DataDir -Parent
if (-not $SecretsDir) { $SecretsDir = if ($env:SENTINEL_DEV_SECRETS) { $env:SENTINEL_DEV_SECRETS } else { Join-Path $base 'secrets' } }
if (-not $ArtifactRoot) { $ArtifactRoot = Join-Path $base 'artifacts' }
if (-not $ProviderSecretsDir) { $ProviderSecretsDir = Join-Path $base 'provider-secrets' }
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path

function New-RandomSecret {
    $bytes = New-Object byte[] 32
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    # URL-safe, no characters that need quoting in a connection URL
    return ([Convert]::ToBase64String($bytes)).TrimEnd('=').Replace('+', '-').Replace('/', '_')
}

function Protect-File([string]$Path) {
    # Remove inherited permissions; grant only the current user.
    & icacls $Path /inheritance:r /grant:r "$($env:USERNAME):(R,W)" | Out-Null
}

foreach ($exe in 'initdb.exe', 'pg_ctl.exe', 'psql.exe') {
    if (-not (Test-Path (Join-Path $PgBin $exe))) { throw "PostgreSQL binary not found: $(Join-Path $PgBin $exe). Set -PgBin or SENTINEL_PG_BIN." }
}
New-Item -ItemType Directory -Force $SecretsDir | Out-Null

$superPwFile = Join-Path $SecretsDir 'pg_superuser_password.txt'
$appPwFile = Join-Path $SecretsDir 'pg_app_password.txt'

# 1. initdb (once)
if (Test-Path (Join-Path $DataDir 'PG_VERSION')) {
    Write-Host "Data directory already initialised: $DataDir"
} else {
    if (-not (Test-Path $superPwFile)) {
        [IO.File]::WriteAllText($superPwFile, (New-RandomSecret))
        Protect-File $superPwFile
    }
    & (Join-Path $PgBin 'initdb.exe') -D $DataDir -U postgres --pwfile=$superPwFile -A scram-sha-256 -E UTF8 --no-locale | Write-Host
    if ($LASTEXITCODE -ne 0) { throw "initdb failed ($LASTEXITCODE)" }
    # Local-only listener, explicit port; appended settings override earlier defaults.
    Add-Content -Path (Join-Path $DataDir 'postgresql.conf') -Value @"

# --- PROJECT SENTINEL development overrides (ADR-034) ---
listen_addresses = '127.0.0.1'
port = $Port
"@
    Write-Host "Initialised data directory: $DataDir"
}

# 2. start (if not running)
& (Join-Path $PSScriptRoot 'Start-DevDatabase.ps1') -PgBin $PgBin -DataDir $DataDir

# 3. role + database (idempotent). SQL goes through stdin so passwords never appear on a command line.
if (-not (Test-Path $appPwFile)) {
    [IO.File]::WriteAllText($appPwFile, (New-RandomSecret))
    Protect-File $appPwFile
}
$appPw = [IO.File]::ReadAllText($appPwFile).Trim()
$env:PGPASSWORD = [IO.File]::ReadAllText($superPwFile).Trim()
try {
    $sql = @"
SELECT 'CREATE ROLE $AppRole LOGIN CREATEDB'
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '$AppRole') \gexec
ALTER ROLE $AppRole WITH LOGIN CREATEDB PASSWORD '$appPw';
SELECT 'CREATE DATABASE $AppDatabase OWNER $AppRole ENCODING ''UTF8'' TEMPLATE template0'
WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = '$AppDatabase') \gexec
"@
    $sql | & (Join-Path $PgBin 'psql.exe') -h 127.0.0.1 -p $Port -U postgres -d postgres -v ON_ERROR_STOP=1 -q -X | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "role/database setup failed ($LASTEXITCODE)" }
} finally {
    Remove-Item Env:\PGPASSWORD -ErrorAction SilentlyContinue
}
Write-Host "Role '$AppRole' and database '$AppDatabase' are present."

# 4. .env (only if absent)
$envFile = Join-Path $repoRoot '.env'
if (Test-Path $envFile) {
    Write-Host ".env already exists - not modified. Ensure SENTINEL_DATABASE_URL points to $AppDatabase on 127.0.0.1:$Port."
} else {
    # Provider credentials that Sentinel stores are encrypted (ADR-044); the folder is closed to other accounts as well.
    New-Item -ItemType Directory -Force $ProviderSecretsDir | Out-Null
    & icacls $ProviderSecretsDir /inheritance:r /grant:r "$($env:USERNAME):(OI)(CI)F" | Out-Null
    $lines = @(
        '# Local development settings (git-ignored). Generated by scripts/dev/Initialize-DevDatabase.ps1',
        'SENTINEL_ENVIRONMENT=development',
        "SENTINEL_DATABASE_URL=postgresql+psycopg://${AppRole}:${appPw}@127.0.0.1:${Port}/${AppDatabase}",
        "SENTINEL_ARTIFACT_ROOT=$ArtifactRoot",
        "SENTINEL_SECRETS_DIR=$ProviderSecretsDir",
        "SENTINEL_API_PORT=$ApiPort",
        'SENTINEL_SANDBOX_RUNTIME=disabled',
        'SENTINEL_USAGE_MODE=PERSONAL_NON_COMMERCIAL_RESEARCH'
    )
    [IO.File]::WriteAllLines($envFile, $lines)
    Protect-File $envFile
    Write-Host "Wrote $envFile (git-ignored, current user only)."
}
