<#
.SYNOPSIS
  Install Sentinel for the current user: PostgreSQL, Python packages, database, interface. No administrator rights.

.DESCRIPTION
  What it does, in this order:
    1. looks for Python 3.13 or 3.14 (64 bit). Without a finished interface in the package it needs Node.js 24 or newer too.
       If something is missing, it says how to get it and stops.
    2. downloads the PostgreSQL 18.7 files from EnterpriseDB (about 390 MB) and compares their SHA-256 with the value below.
       Only the server is unpacked. It is not a Windows service and listens on 127.0.0.1 only.
    3. creates the database with random passwords and writes `.env` (git-ignored, readable for you only)
    4. creates backend\.venv and installs the pinned packages; pip refuses a file with another hash
    5. applies the database migrations
    6. only without a finished interface: installs the pinned npm packages without their install scripts and builds it
  Safe to run again: finished steps are recognised, and an existing database or `.env` is never overwritten.
  It changes no system setting, no PATH and no registry key. To remove Sentinel, stop it and delete this folder and the data folder.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File scripts\Install-Sentinel.ps1
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File scripts\Install-Sentinel.ps1 -DataFolder D:\Sentinel -Shortcut
#>
[CmdletBinding()]
param(
    [string]$DataFolder,           # where the database and stored files live; default: %LOCALAPPDATA%\Sentinel
    [string]$PostgresZip,          # a copy of the PostgreSQL package that you already have
    [int]$ApiPort = 8000,
    [switch]$Shortcut              # also put an icon on the desktop
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'   # the progress bar of Windows PowerShell slows downloads down
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
. (Join-Path $PSScriptRoot 'Paths.ps1')

# EnterpriseDB publishes no checksum. This is the value of the file this project was developed with (2026-12-14).
$package = 'postgresql-18.7-4-windows-x64-binaries.zip'
$packageUrl = "https://get.enterprisedb.com/postgresql/$package"
$packageHash = 'c9bf7cec5fc3943bd89a3212db22d23394b1b14fa021432395bd1cbd05e77347'

function Invoke-Step([string]$What, [scriptblock]$Command) {
    # Windows PowerShell turns every line on standard error into an error; only the exit code counts here.
    $ErrorActionPreference = 'Continue'
    & $Command 2>&1 | Out-File $log -Append -Encoding utf8
    if ($LASTEXITCODE -ne 0) { throw "$What failed. Details: $log" }
}

function Find-Python {
    foreach ($candidate in @('py', '-3.13'), @('py', '-3.14'), @('python'), @('python3')) {
        $command = Get-Command $candidate[0] -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if (-not $command) { continue }
        $options = @($candidate | Select-Object -Skip 1)
        $ErrorActionPreference = 'Continue'
        $answer = & $command.Source @options -c 'import struct, sys; print(sys.version_info[0], sys.version_info[1], struct.calcsize(chr(80)) * 8)' 2>$null
        $ErrorActionPreference = 'Stop'
        if ($answer -match '^3 (13|14) 64$') { 
            $found = @($command.Source) + $options
            return , $found
        }
    }
}

function Test-PortFree([int]$Port) {
    $listener = New-Object Net.Sockets.TcpListener ([Net.IPAddress]::Loopback, $Port)
    try { $listener.Start(); return $true } catch { return $false } finally { $listener.Stop() }
}

function Expand-Server([string]$Zip, [string]$Target) {
    # pgAdmin, documentation and headers are not needed. The folder gets its final name last, so half a copy is never used.
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $part = "$Target.part"
    if (Test-Path $part) { Remove-Item $part -Recurse -Force }
    $archive = [IO.Compression.ZipFile]::OpenRead($Zip)
    try {
        foreach ($entry in $archive.Entries) {
            if ($entry.FullName -notmatch '^pgsql/(bin|lib|share)/.*[^/]$' -and $entry.FullName -ne 'pgsql/server_license.txt') { continue }
            $file = [IO.Path]::GetFullPath((Join-Path $part $entry.FullName))
            if (-not $file.StartsWith([IO.Path]::GetFullPath($part) + '\')) { throw "unexpected path in the package: $($entry.FullName)" }
            [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($file)) | Out-Null
            [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $file)
        }
    } finally { $archive.Dispose() }
    Move-Item $part $Target
}

try {
    if (-not [Environment]::Is64BitOperatingSystem) { throw 'Sentinel needs 64-bit Windows.' }

    # A release package holds the finished interface; a copy of the repository does not.
    $prebuilt = Test-Path (Join-Path $repo 'frontend\dist\prebuilt.txt')
    Write-Host '1/6  Looking for the programs that Sentinel needs...'
    $python = Find-Python
    if (-not $python) { throw 'Python 3.13 or 3.14 (64 bit) was not found. Get it with: winget install Python.Python.3.13' }
    if (-not $prebuilt) {
        $node = Get-Command node -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if (-not $node -or -not ((& $node.Source --version) -match '^v(\d+)\.') -or [int]$Matches[1] -lt 24) {
            throw 'Node.js 24 or newer was not found. Get it with: winget install OpenJS.NodeJS.LTS'
        }
    }

    if ($DataFolder) {
        $base = [IO.Path]::GetFullPath($DataFolder)
        if (($base + '\').StartsWith($repo + '\', 'OrdinalIgnoreCase')) { throw 'The data folder must be outside the program folder.' }
    } else { $base = Get-SentinelHome }
    if ($base -eq [IO.Path]::GetPathRoot($base)) { throw 'The data folder cannot be a whole drive.' }
    if ((Test-Path $base) -and -not (Test-Path (Join-Path $base 'install.log')) -and (Get-ChildItem $base -Force | Select-Object -First 1)) {
        throw "The data folder must be new or empty: $base"   # its access rights are changed below
    }
    if ($DataFolder) {
        [IO.File]::WriteAllText((Join-Path $repo '.sentinel-home'), $base)
        $env:SENTINEL_HOME = $base
    }
    New-Item -ItemType Directory -Force $base | Out-Null
    # Passwords, backups and stored source end up here: close the folder to other accounts.
    & icacls $base /inheritance:r /grant:r "$($env:USERNAME):(OI)(CI)F" '*S-1-5-18:(OI)(CI)F' | Out-Null
    $log = Join-Path $base 'install.log'
    Add-Content $log "--- $(Get-Date -Format s)" -Encoding UTF8
    Write-Host "     Data folder: $base"

    $server = Join-Path $base 'postgresql'
    $pgBin = Get-SentinelPgBin
    if (Test-Path (Join-Path $pgBin 'initdb.exe')) {
        Write-Host '2/6  PostgreSQL is already there.'
    } else {
        $zip = $PostgresZip
        if (-not $zip) {
            $zip = Join-Path $base $package
            if (-not (Test-Path $zip)) {
                Write-Host '2/6  Downloading PostgreSQL (about 390 MB)...'
                [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
                Invoke-WebRequest $packageUrl -OutFile "$zip.part" -UseBasicParsing
                Move-Item "$zip.part" $zip
            }
        }
        if ((Get-FileHash $zip -Algorithm SHA256).Hash -ne $packageHash) {
            throw "The PostgreSQL package is not the expected file and was not used. Delete it and try again: $zip"
        }
        Write-Host '2/6  Unpacking PostgreSQL...'
        Expand-Server $zip $server
        if (-not $PostgresZip) { Remove-Item $zip }
    }

    Write-Host '3/6  Creating the database...'
    $data = Get-SentinelPgData
    $options = @{ ApiPort = $ApiPort }
    if (-not (Test-Path (Join-Path $data 'PG_VERSION'))) {
        $port = 5432..5449 | Where-Object { Test-PortFree $_ } | Select-Object -First 1
        if (-not $port) { throw 'No free port between 5432 and 5449 for the database.' }
        $options.Port = $port
    } else {
        $line = Get-Content (Join-Path $data 'postgresql.conf') | Where-Object { $_ -match '^port\s*=\s*(\d+)' } | Select-Object -Last 1
        if ($line -match '(\d+)') { $options.Port = [int]$Matches[1] }
    }
    & (Join-Path $PSScriptRoot 'dev\Initialize-DevDatabase.ps1') @options *>&1 | Out-File $log -Append -Encoding utf8

    $venv = Join-Path $repo 'backend\.venv\Scripts\python.exe'
    if (-not (Test-Path $venv)) {
        Write-Host '4/6  Installing the Python packages...'
        $program = $python[0]
        $rest = @($python | Select-Object -Skip 1)
        Invoke-Step 'Creating the Python environment' { & $program @rest -m venv (Join-Path $repo 'backend\.venv') }
    } else { Write-Host '4/6  Updating the Python packages...' }
    Invoke-Step 'Installing the Python packages' {
        & $venv -m pip install --disable-pip-version-check --require-hashes --no-deps -r (Join-Path $repo 'backend\requirements.lock.txt')
    }
    Invoke-Step 'Installing Sentinel' {
        & $venv -m pip install --disable-pip-version-check --no-deps --no-build-isolation -e (Join-Path $repo 'backend')
    }

    Write-Host '5/6  Preparing the database...'
    Push-Location $repo
    try { Invoke-Step 'Updating the database' { & $venv -m sentinel.cli prepare } } finally { Pop-Location }

    if ($prebuilt) {
        Write-Host '6/6  The interface is part of the package.'
    } else {
        Write-Host '6/6  Building the interface...'
        $frontend = Join-Path $repo 'frontend'
        Invoke-Step 'Installing the npm packages' { & cmd /c "cd /d `"$frontend`" && npm ci --ignore-scripts --no-audit --no-fund" }
        Invoke-Step 'Building the interface' { & cmd /c "cd /d `"$frontend`" && npm run build" }
    }

    & (Join-Path $PSScriptRoot 'dev\Stop-DevDatabase.ps1') *>&1 | Out-File $log -Append -Encoding utf8
    if ($Shortcut) { & (Join-Path $PSScriptRoot 'Start-Sentinel.ps1') -Shortcut }
    Write-Host ''
    Write-Host 'Done. Double-click Sentinel.cmd to start. The first start asks for a password for "admin".' -ForegroundColor Green
    exit 0
} catch {
    Write-Host ''
    Write-Host "Not finished: $($_.Exception.Message)" -ForegroundColor Red
    Write-Host 'After fixing it, run the installation again. It continues where it stopped.'
    exit 1
}
