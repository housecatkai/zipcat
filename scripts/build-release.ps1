<#
.SYNOPSIS
    Builds ZipCat release binaries, portable ZIP, and Windows MSI installer.
.EXAMPLE
    .\scripts\build-release.ps1
#>
[CmdletBinding()]
param(
    [string]$Version = ''
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Push-Location $root

try {
    if ([string]::IsNullOrWhiteSpace($Version)) {
        $toml = Get-Content (Join-Path $root 'Cargo.toml') -Raw
        $match = [regex]::Match($toml, '(?m)^version\s*=\s*"([^"]+)"')
        if (-not $match.Success) { throw 'Could not read version from Cargo.toml' }
        $Version = $match.Groups[1].Value
    }

    Write-Host "Building ZipCat v$Version release binaries..." -ForegroundColor Cyan
    cargo build --release --workspace
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed (exit $LASTEXITCODE)" }

    $dist = Join-Path $root 'dist'
    $stage = Join-Path $dist 'zipcat-portable'
    if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
    New-Item -ItemType Directory -Path $stage -Force | Out-Null

    Copy-Item target\release\zipcat.exe, target\release\zipcat-updater.exe, target\release\zc.exe, target\release\zipcat_shell.dll $stage
    New-Item -ItemType Directory -Path (Join-Path $stage 'assets') -Force | Out-Null
    Copy-Item assets\logo.svg, assets\zipcat.ico, assets\zipcat-archive.ico (Join-Path $stage 'assets')
    Copy-Item README.md, LICENSE, CHANGELOG.md $stage

    $zipName = "zipcat-$Version-x86_64-pc-windows-msvc.zip"
    $zipPath = Join-Path $dist $zipName
    if (Test-Path $zipPath) { Remove-Item $zipPath -Force }
    Compress-Archive -Path "$stage\*" -DestinationPath $zipPath -Force
    $zipHash = (Get-FileHash -Algorithm SHA256 $zipPath).Hash.ToLowerInvariant()
    Set-Content -Path "$zipPath.sha256" -Value "$zipHash  $zipName" -NoNewline
    Write-Host "Created $zipPath" -ForegroundColor Green

    Write-Host "Building MSI installer with WiX Toolset 5..." -ForegroundColor Cyan
    dotnet tool restore
    if ($LASTEXITCODE -ne 0) { throw 'dotnet tool restore failed (install .NET SDK to build MSI locally)' }

    $msiVersion = ($Version -split '-')[0]
    $msiName = "ZipCat-$Version-x64.msi"
    $msiPath = Join-Path $dist $msiName
    $binDir = Join-Path $root 'target\release'
    dotnet wix build installer\ZipCat.wxs -arch x64 -d Version=$msiVersion -d "BinDir=$binDir" -o $msiPath
    if ($LASTEXITCODE -ne 0) { throw "dotnet wix build failed (exit $LASTEXITCODE)" }

    $msiHash = (Get-FileHash -Algorithm SHA256 $msiPath).Hash.ToLowerInvariant()
    Set-Content -Path "$msiPath.sha256" -Value "$msiHash  $msiName" -NoNewline
    Write-Host "Created $msiPath" -ForegroundColor Green
}
finally {
    Pop-Location
}
