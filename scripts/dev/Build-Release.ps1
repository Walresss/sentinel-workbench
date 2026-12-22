<#
.SYNOPSIS
  Make the release package: the committed files and the finished interface, so that nobody needs Node.js to install it.

.DESCRIPTION
  Run "npm ci --ignore-scripts" and "npm run build" in frontend first. The package holds the files of the last commit, not
  the ones of the working folder, plus frontend\dist. .github\workflows\release.yml calls this for a tag.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Target,   # folder for the package and its checksum
    [string]$Tag                             # stops if this is not the tag of the version
)
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$line = Select-String -Path (Join-Path $repo 'backend\src\sentinel\__init__.py') -Pattern '^__version__ = "([0-9.]+)"$'
$version = $line.Matches[0].Groups[1].Value
if ($Tag -and $Tag -ne "v$version") { throw "The tag $Tag does not fit the version $version." }
$dist = Join-Path $repo 'frontend\dist'
foreach ($needed in 'index.html', 'assets\third-party-notices.txt') {
    if (-not (Test-Path (Join-Path $dist $needed))) { throw "The interface is not built: $needed is missing." }
}

$name = "sentinel-workbench-$version"
New-Item -ItemType Directory -Force $Target | Out-Null
$zip = Join-Path (Resolve-Path $Target).Path "$name.zip"
if (Test-Path $zip) { throw "There is already a package: $zip" }
& git -C $repo archive --format=zip "--prefix=$name/" "--output=$zip" HEAD
if ($LASTEXITCODE -ne 0) { throw 'git could not write the package.' }

Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
$archive = [IO.Compression.ZipFile]::Open($zip, 'Update')
try {
    foreach ($file in Get-ChildItem $dist -Recurse -File | Where-Object Name -ne 'prebuilt.txt') {
        $entry = "$name/frontend/dist/" + $file.FullName.Substring($dist.Length + 1).Replace('\', '/')
        [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive, $file.FullName, $entry) | Out-Null
    }
    $writer = New-Object IO.StreamWriter $archive.CreateEntry("$name/frontend/dist/prebuilt.txt").Open()
    $writer.Write("The finished interface of Sentinel $version. Install and start scripts do not build it again while this file is here.`n")
    $writer.Dispose()
} finally { $archive.Dispose() }

$hash = (Get-FileHash $zip -Algorithm SHA256).Hash.ToLower()
[IO.File]::WriteAllText("$zip.sha256", "$hash  $name.zip`n")
Write-Host "$zip"
Write-Host "SHA-256 $hash"
