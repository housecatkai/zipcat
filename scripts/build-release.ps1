<#
.SYNOPSIS
    Builds ZipCat release binaries, Windows 11 Sparse MSIX context-menu package,
    portable ZIP, and Windows MSI installer.
.EXAMPLE
    .\scripts\build-release.ps1
#>
[CmdletBinding()]
param(
    [string]$Version = '',
    [string]$SignThumbprint = $env:HCK_SIGN_THUMBPRINT,
    [string]$TimestampUrl = 'http://timestamp.digicert.com'
)

function Resolve-WinSdkTool([string]$ToolName) {
    $cmd = Get-Command $ToolName -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source -First 1
    if ($cmd) { return $cmd }
    $kits = "${env:ProgramFiles(x86)}\Windows Kits\10\bin"
    if (Test-Path $kits) {
        $found = Get-ChildItem -Path $kits -Filter $ToolName -Recurse -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -match '\\x64\\' } |
            Sort-Object FullName -Descending |
            Select-Object -ExpandProperty FullName -First 1
        if ($found) { return $found }
    }
    throw "Required Windows SDK tool '$ToolName' was not found in PATH or Windows Kits."
}

function Save-IconPng([string]$IcoPath, [int]$Size, [string]$DestPng) {
    Add-Type -AssemblyName System.Drawing
    $ico = New-Object System.Drawing.Icon($IcoPath, $Size, $Size)
    $bmp = New-Object System.Drawing.Bitmap($Size, $Size, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.Clear([System.Drawing.Color]::Transparent)
    $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
    $g.DrawIcon($ico, (New-Object System.Drawing.Rectangle(0, 0, $Size, $Size)))
    $g.Dispose()
    $bmp.Save($DestPng, [System.Drawing.Imaging.ImageFormat]::Png)
    $bmp.Dispose()
    $ico.Dispose()
}

function Build-SparseMsixPackage([string]$RootDir, [string]$MsiVer, [string]$OutDir) {
    $makeappx = Resolve-WinSdkTool 'makeappx.exe'
    $signtool = Resolve-WinSdkTool 'signtool.exe'

    $sparseStage = Join-Path $OutDir 'sparse-stage'
    if (Test-Path $sparseStage) { Remove-Item $sparseStage -Recurse -Force }
    $assetsDir = Join-Path $sparseStage 'Assets'
    New-Item -ItemType Directory -Path $assetsDir -Force | Out-Null

    $icoPath = Join-Path $RootDir 'assets\zipcat.ico'
    Save-IconPng -IcoPath $icoPath -Size 44 -DestPng (Join-Path $assetsDir 'Square44x44Logo.png')
    Save-IconPng -IcoPath $icoPath -Size 150 -DestPng (Join-Path $assetsDir 'Square150x150Logo.png')

    $manifestTemplate = Get-Content -LiteralPath (Join-Path $RootDir 'installer\sparse\AppxManifest.xml') -Raw
    $appxVer = "$MsiVer.0"

    $ephemeralCert = $null
    try {
        if (-not [string]::IsNullOrWhiteSpace($SignThumbprint)) {
            $signingCert = Get-ChildItem Cert:\CurrentUser\My, Cert:\LocalMachine\My |
                Where-Object { $_.Thumbprint -ieq $SignThumbprint } |
                Select-Object -First 1
            if (-not $signingCert) {
                throw "Signing certificate with thumbprint '$SignThumbprint' was not found."
            }
            $publisherSubject = $signingCert.Subject
        }
        else {
            $publisherSubject = 'CN=Housecat'
            $ephemeralCert = New-SelfSignedCertificate `
                -Type Custom `
                -Subject $publisherSubject `
                -KeyUsage DigitalSignature `
                -FriendlyName 'ZipCat Sparse Package Ephemeral Build Certificate' `
                -CertStoreLocation 'Cert:\CurrentUser\My' `
                -NotAfter (Get-Date).AddYears(10) `
                -TextExtension @('2.5.29.37={text}1.3.6.1.5.5.7.3.3', '2.5.29.19={text}')
            $signingCert = $ephemeralCert
        }

        $manifestXml = $manifestTemplate.Replace('__APPX_VERSION__', $appxVer).Replace('Publisher="CN=Housecat"', "Publisher=`"$publisherSubject`"")
        [System.IO.File]::WriteAllText((Join-Path $sparseStage 'AppxManifest.xml'), $manifestXml, (New-Object System.Text.UTF8Encoding($false)))

        $msixOut = Join-Path $OutDir 'ZipCatSparse.msix'
        $cerOut = Join-Path $OutDir 'ZipCatSparse.cer'
        if (Test-Path $msixOut) { Remove-Item $msixOut -Force }
        if (Test-Path $cerOut) { Remove-Item $cerOut -Force }

        Write-Host "Packing Windows 11 Sparse MSIX ($msixOut)..." -ForegroundColor Cyan
        & $makeappx pack /d $sparseStage /p $msixOut /nv /o
        if ($LASTEXITCODE -ne 0) { throw "makeappx pack failed (exit $LASTEXITCODE)" }

        Export-Certificate -Cert $signingCert -FilePath $cerOut -Force | Out-Null

        if (-not [string]::IsNullOrWhiteSpace($SignThumbprint)) {
            & $signtool sign /sha1 $signingCert.Thumbprint /fd SHA256 /tr $TimestampUrl /td SHA256 $msixOut
        }
        else {
            & $signtool sign /sha1 $signingCert.Thumbprint /fd SHA256 $msixOut
        }
        if ($LASTEXITCODE -ne 0) { throw "signtool failed for $msixOut (exit $LASTEXITCODE)" }
    }
    finally {
        if ($ephemeralCert) {
            Remove-Item -LiteralPath "Cert:\CurrentUser\My\$($ephemeralCert.Thumbprint)" -Force -ErrorAction SilentlyContinue
        }
        if (Test-Path $sparseStage) {
            Remove-Item $sparseStage -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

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
    $msiVersion = ($Version -split '-')[0]

    Write-Host "Building ZipCat v$Version release binaries..." -ForegroundColor Cyan
    cargo build --release --workspace
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed (exit $LASTEXITCODE)" }

    $binDir = Join-Path $root 'target\release'
    Build-SparseMsixPackage -RootDir $root -MsiVer $msiVersion -OutDir $binDir

    $dist = Join-Path $root 'dist'
    $stage = Join-Path $dist 'zipcat-portable'
    if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
    New-Item -ItemType Directory -Path $stage -Force | Out-Null

    Copy-Item target\release\zipcat.exe, target\release\zipcat-updater.exe, target\release\zc.exe, target\release\zipcat_shell.dll, target\release\ZipCatSparse.msix, target\release\ZipCatSparse.cer $stage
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
    dotnet wix extension add WixToolset.Util.wixext/5.0.2
    if ($LASTEXITCODE -ne 0) { throw 'dotnet wix extension add WixToolset.Util.wixext failed' }

    $msiName = "ZipCat-$Version-x64.msi"
    $msiPath = Join-Path $dist $msiName
    dotnet wix build installer\ZipCat.wxs -ext WixToolset.Util.wixext -arch x64 -d Version=$msiVersion -d "BinDir=$binDir" -o $msiPath
    if ($LASTEXITCODE -ne 0) { throw "dotnet wix build failed (exit $LASTEXITCODE)" }

    $msiHash = (Get-FileHash -Algorithm SHA256 $msiPath).Hash.ToLowerInvariant()
    Set-Content -Path "$msiPath.sha256" -Value "$msiHash  $msiName" -NoNewline
    Write-Host "Created $msiPath" -ForegroundColor Green
}
finally {
    Pop-Location
}
