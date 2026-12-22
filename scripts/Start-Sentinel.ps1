<#
.SYNOPSIS
  Start Sentinel with one double-click (Sentinel.cmd): database, update, API, worker, browser. Enter stops it again.

.DESCRIPTION
  If the database belongs to an older version, a backup is written first and the update is applied afterwards.
  API and worker run without a window of their own and write to the log folder. They end with this window.
  Nothing in `.env` is changed. If it names no folder for provider credentials, the one next to the database is used.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File scripts\Start-Sentinel.ps1
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File scripts\Start-Sentinel.ps1 -Shortcut     # puts an icon on the desktop
#>
[CmdletBinding()]
param(
    [switch]$Shortcut,
    [switch]$NoBrowser,
    [switch]$NoBuild,
    [string]$PgBin,
    [string]$DataDir,
    [string]$BackupDir,
    [string]$LogDir
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Paths.ps1')
if (-not $PgBin) { $PgBin = Get-SentinelPgBin }
if (-not $DataDir) { $DataDir = Get-SentinelPgData }
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$python = Join-Path $repo 'backend\.venv\Scripts\python.exe'
$base = Split-Path $DataDir -Parent
if (-not $BackupDir) { $BackupDir = Join-Path $base 'backups' }
if (-not $LogDir) { $LogDir = Join-Path $base 'logs' }
$marker = Join-Path $base 'database-started-by-sentinel'

if ($Shortcut) {
    $file = Join-Path ([Environment]::GetFolderPath('Desktop')) 'Sentinel.lnk'
    $link = (New-Object -ComObject WScript.Shell).CreateShortcut($file)
    $link.TargetPath = Join-Path $repo 'Sentinel.cmd'
    $link.WorkingDirectory = $repo
    $link.IconLocation = Join-Path $PSScriptRoot 'sentinel.ico'
    $link.Description = 'Sentinel'
    $link.Save()
    Write-Host "Shortcut created: $file"
    exit 0
}

function Get-Setting([string]$Name) {
    # The same order as the application: environment first, then .env
    $value = [Environment]::GetEnvironmentVariable($Name)
    if ($value) { return $value }
    $line = Get-Content (Join-Path $repo '.env') -Encoding UTF8 | Where-Object { $_ -match "^$Name=(.+)$" } | Select-Object -Last 1
    if ($line) { return ($line -replace "^$Name=", '').Trim().Trim('"', "'") }
}

function Test-Sentinel {
    try { return (Invoke-RestMethod "$address/healthz" -TimeoutSec 2).status -eq 'ok' } catch { return $false }
}

function Invoke-Sentinel([string]$Command) {
    $ErrorActionPreference = 'Continue'   # Windows PowerShell turns every line on standard error into an error
    $output = & $python -m sentinel.cli $Command 2> (Join-Path $LogDir "$Command.log")
    if ($LASTEXITCODE -ne 0) { throw "'$Command' failed. Details: $(Join-Path $LogDir "$Command.log")" }
    return $output
}

function Invoke-Database([string]$Action) {
    # In a console of its own: closing this window with X would otherwise end the database in the middle of its work.
    $options = @{
        status = 'status'
        start  = "-l `"$(Join-Path $base 'postgresql.log')`" -w -t 60 start"
        stop   = '-m fast -w stop'
    }
    $process = Start-Process (Join-Path $PgBin 'pg_ctl.exe') "-D `"$DataDir`" $($options[$Action])" -WindowStyle Hidden -PassThru
    $null = $process.Handle   # Windows PowerShell 5.1: needed for ExitCode
    $process.WaitForExit()    # for pg_ctl only, not for the database it starts
    return $process.ExitCode -eq 0
}

function Start-Part([string]$Module) {
    $log = Join-Path $LogDir $Module
    Start-Process $python -ArgumentList '-m', $Module -WorkingDirectory $repo -NoNewWindow -PassThru `
        -RedirectStandardOutput "$log.log" -RedirectStandardError "$log.err.log"
}

$parts = @()
$startedDatabase = $false
$failed = $false
try {
    if (-not (Test-Path (Join-Path $repo '.env')) -or -not (Test-Path $python)) {
        throw 'Sentinel is not installed on this computer yet. Run Install.cmd first.'
    }
    $port = Get-Setting 'SENTINEL_API_PORT'
    if (-not $port) { $port = 8000 }
    $address = "http://127.0.0.1:$port"
    if (Test-Sentinel) {
        Write-Host "Sentinel is already running: $address"
        if (-not $NoBrowser) { Start-Process $address }
        exit 0
    }
    New-Item -ItemType Directory -Force $LogDir | Out-Null

    Write-Host '1/4  Starting the database...'
    if (Invoke-Database 'status') {
        # The marker names the window that started the database. If that window is gone (closed with X), this one takes over;
        # if it is open, the database belongs to it and stays on when this window ends.
        $owner = if (Test-Path $marker) { Get-Content $marker -TotalCount 1 } else { $null }
        if ($owner -and -not (Get-Process -Id $owner -ErrorAction SilentlyContinue | Where-Object Name -eq 'powershell')) {
            $startedDatabase = $true
            Set-Content $marker $PID
        }
    } else {
        if (-not (Invoke-Database 'start')) { throw "The database did not start. Details: $(Join-Path $base 'postgresql.log')" }
        $startedDatabase = $true
        Set-Content $marker $PID
    }

    if (-not (Get-Setting 'SENTINEL_SECRETS_DIR')) {
        $secrets = Join-Path $base 'provider-secrets'
        if (-not (Test-Path $secrets)) {
            New-Item -ItemType Directory $secrets | Out-Null
            & icacls $secrets /inheritance:r /grant:r "$($env:USERNAME):(OI)(CI)F" | Out-Null
        }
        $env:SENTINEL_SECRETS_DIR = $secrets
    }

    Write-Host '2/4  Checking the version...'
    $check = Invoke-Sentinel 'start-check' | Select-Object -Last 1 | ConvertFrom-Json
    if ($check.database -eq 'unknown') { throw 'The database belongs to a newer version of Sentinel. Update the program.' }
    if ($check.database -eq 'behind') {
        Write-Host '     New version: writing a backup, then updating the database...'
        & (Join-Path $PSScriptRoot 'dev\Backup-DevDatabase.ps1') -Target $BackupDir -PgBin $PgBin 6>&1 | ForEach-Object { Write-Host "     $_" }
        if ($LASTEXITCODE -ne 0) { throw 'The backup failed. The database was not touched.' }
    }
    Invoke-Sentinel 'prepare' | Out-Null
    if ($check.users -eq 0) {
        Write-Host '     There is no account yet. Choose a password for "admin", at least 12 characters (hidden while you type):'
        & $python -m sentinel.cli create-user --username admin --display-name Admin --role admin
        if ($LASTEXITCODE -ne 0) { throw 'The account was not created.' }
    }

    $frontend = Join-Path $repo 'frontend'
    $page = Get-Item (Join-Path $frontend 'dist\index.html') -ErrorAction SilentlyContinue
    $newest = Get-ChildItem (Join-Path $frontend 'src') -Recurse -File | Sort-Object LastWriteTime | Select-Object -Last 1
    $prebuilt = Test-Path (Join-Path $frontend 'dist\prebuilt.txt')   # from a release package; the next build removes it
    if (-not $NoBuild -and -not $prebuilt -and (-not $page -or $page.LastWriteTime -lt $newest.LastWriteTime)) {
        Write-Host '     Building the interface...'
        $log = Join-Path $LogDir 'build.log'
        & cmd /c "cd /d `"$frontend`" && npm run build > `"$log`" 2>&1"
        if ($LASTEXITCODE -ne 0) { throw "The interface could not be built. Details: $log" }
    }

    Write-Host '3/4  Starting the program...'
    $api = Start-Part 'sentinel.api'
    $parts += $api
    $parts += Start-Part 'sentinel.worker'
    $deadline = (Get-Date).AddSeconds(60)
    while (-not (Test-Sentinel)) {
        if ($api.HasExited -or (Get-Date) -gt $deadline) { throw "The program did not start. Details: $LogDir\sentinel.api.log" }
        Start-Sleep -Milliseconds 300
    }
    Write-Host "4/4  Sentinel is running: $address"
    if (-not $NoBrowser) { Start-Process $address }
    Write-Host ''
    Read-Host 'Sentinel runs as long as this window is open. Press Enter to stop it' | Out-Null
} catch {
    $failed = $true
    Write-Host ''
    Write-Host "Failed: $($_.Exception.Message)" -ForegroundColor Red
} finally {
    $ErrorActionPreference = 'Continue'
    foreach ($part in $parts) { if (-not $part.HasExited) { & taskkill /PID $part.Id /T /F 2>&1 | Out-Null } }
    if ($startedDatabase -and (Invoke-Database 'stop')) { Remove-Item $marker -ErrorAction SilentlyContinue }
}
if ($failed) { exit 1 }
Write-Host 'Sentinel has stopped.'
