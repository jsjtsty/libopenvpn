param(
    [string]$VcpkgRoot = "D:\CodeSpace\vcpkg",
    [string]$Triplet = "x64-windows-static",
    [string]$Arch = "x64",
    [string]$DepsDir = "",
    [string]$DownloadDir = "",
    [switch]$SkipVcpkg
)

$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$ProjectDir = Split-Path -Parent $ScriptDir
$OpenVpn3Dir = Join-Path $ProjectDir "third_party\openvpn3"

if (-not $DepsDir) {
    $DepsDir = Join-Path $ProjectDir "build\deps"
}
if (-not $DownloadDir) {
    $DownloadDir = Join-Path $ProjectDir "build\downloads"
}

$Prefix = Join-Path $DepsDir $Arch
$WorkDir = Join-Path $DepsDir "src-$Arch"
$IncludeDir = Join-Path $Prefix "include"
$LibDir = Join-Path $Prefix "lib"
$DebugLibDir = Join-Path $Prefix "debug\lib"

$AsioVersion = "asio-1-24-0"
$AsioSha256 = "cbcaaba0f66722787b1a7c33afe1befb3a012b5af3ad7da7ff0f6b8c9b7a8a5b"
$OpenSslVersion = "3.5.10"
$OpenSslSha256 = "809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03"
$LwipVersion = "2.2.0"
$LwipTag = "STABLE-" + ($LwipVersion -replace "\.", "_") + "_RELEASE"
$LwipSha256 = "631bead5344605141ab5367dc7913eb81671469d5467c40cdb29701313855afe"

New-Item -ItemType Directory -Force -Path $DownloadDir, $IncludeDir, $LibDir, $DebugLibDir, $WorkDir | Out-Null

function Get-FileSha256([string]$Path) {
    return (Get-FileHash -Path $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Fetch-Archive([string]$Url, [string]$FileName, [string]$ExpectedSha256) {
    $Target = Join-Path $DownloadDir $FileName
    $NeedsDownload = $true
    if (Test-Path $Target) {
        if ((Get-FileSha256 $Target) -eq $ExpectedSha256) {
            $NeedsDownload = $false
        }
    }
    if ($NeedsDownload) {
        Write-Host "==> Downloading $FileName"
        if (Test-Path $Target) { Remove-Item -Force $Target }
        $Part = "$Target.part"
        Invoke-WebRequest -Uri $Url -OutFile $Part -UseBasicParsing
        Move-Item -Force $Part $Target
    }
    $Actual = Get-FileSha256 $Target
    if ($Actual -ne $ExpectedSha256) {
        throw "Checksum mismatch for $FileName : got $Actual, expected $ExpectedSha256"
    }
    return $Target
}

function Stage-VcpkgDeps {
    $VcpkgExe = Join-Path $VcpkgRoot "vcpkg.exe"
    if (-not (Test-Path $VcpkgExe)) {
        throw "vcpkg not found at $VcpkgExe"
    }
    if (-not $SkipVcpkg) {
        Write-Host "==> Installing vcpkg packages ($Triplet): lz4, nlohmann-json, tap-windows6"
        & $VcpkgExe install "lz4:$Triplet" "nlohmann-json:$Triplet" "tap-windows6:$Triplet"
        if ($LASTEXITCODE -ne 0) {
            throw "vcpkg install failed with exit code $LASTEXITCODE"
        }
    }

    $Installed = Join-Path $VcpkgRoot "installed\$Triplet"
    if (-not (Test-Path $Installed)) {
        throw "vcpkg installed directory not found: $Installed"
    }

    Write-Host "==> Staging headers and static libs from $Installed"
    # lz4 headers
    Get-ChildItem (Join-Path $Installed "include") -Filter "lz4*.h" | ForEach-Object {
        Copy-Item -Force $_.FullName (Join-Path $IncludeDir $_.Name)
    }

    # nlohmann/json headers
    $NlohmannDst = Join-Path $IncludeDir "nlohmann"
    if (Test-Path $NlohmannDst) { Remove-Item -Recurse -Force $NlohmannDst }
    Copy-Item -Recurse -Force (Join-Path $Installed "include\nlohmann") $NlohmannDst

    # tap-windows6 header (required by openvpn3 Windows headers)
    $TapHeader = Join-Path $Installed "include\tap-windows.h"
    if (-not (Test-Path $TapHeader)) {
        throw "Missing header: $TapHeader"
    }
    Copy-Item -Force $TapHeader (Join-Path $IncludeDir "tap-windows.h")

    # Release libs
    $Lz4Rel = Join-Path $Installed "lib\lz4.lib"
    if (-not (Test-Path $Lz4Rel)) {
        throw "Missing release lib: $Lz4Rel"
    }
    Copy-Item -Force $Lz4Rel (Join-Path $LibDir "lz4.lib")

    # Debug libs
    $Lz4Debug = Join-Path $Installed "debug\lib\lz4d.lib"
    if (-not (Test-Path $Lz4Debug)) {
        $Lz4Debug = Join-Path $Installed "debug\lib\lz4.lib"
    }
    if (-not (Test-Path $Lz4Debug)) {
        throw "Missing debug lz4 lib in $Installed\debug\lib"
    }
    Copy-Item -Force $Lz4Debug (Join-Path $DebugLibDir "lz4.lib")
}

function Find-VsDevCmd {
    $VsWhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
    if (Test-Path $VsWhere) {
        $InstallPath = (& $VsWhere -latest -property installationPath | Select-Object -First 1)
        if ($InstallPath) {
            $Candidate = Join-Path $InstallPath "VC\Auxiliary\Build\vcvars64.bat"
            if (Test-Path $Candidate) { return $Candidate }
        }
    }
    $Fallback = "C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat"
    if (Test-Path $Fallback) { return $Fallback }
    throw "vcvars64.bat not found"
}

function Find-PerlDir {
    $Cmd = Get-Command perl -ErrorAction SilentlyContinue
    if ($Cmd) { return Split-Path -Parent $Cmd.Source }
    if (Test-Path "C:\Strawberry\perl\bin\perl.exe") { return "C:\Strawberry\perl\bin" }
    throw "perl.exe not found (install Strawberry Perl or add perl to PATH)"
}

function Find-NasmDir {
    $Cmd = Get-Command nasm -ErrorAction SilentlyContinue
    if ($Cmd) { return Split-Path -Parent $Cmd.Source }
    $VcpkgNasm = Get-ChildItem (Join-Path $VcpkgRoot "downloads\tools\nasm") -Recurse -Filter "nasm.exe" -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($VcpkgNasm) { return $VcpkgNasm.DirectoryName }
    $PerlNasm = "C:\Strawberry\c\bin\nasm.exe"
    if (Test-Path $PerlNasm) { return Split-Path -Parent $PerlNasm }
    throw "nasm.exe not found"
}

function Build-OpenSSLVariant([string]$Variant, [string]$ConfigFlags, [string]$CrtFlag, [string]$OutLibDir, [string]$SrcDir, [string]$StageInclude) {
    $BuildDir = Join-Path $WorkDir "openssl-build-$Variant"
    if (Test-Path $BuildDir) { Remove-Item -Recurse -Force $BuildDir }
    New-Item -ItemType Directory -Force -Path $BuildDir | Out-Null

    $VsVars = Find-VsDevCmd
    $PerlDir = Find-PerlDir
    $NasmDir = Find-NasmDir
    $Configure = Join-Path $SrcDir "Configure"
    $InstallDir = Join-Path $WorkDir "openssl-install-$Variant"
    if (Test-Path $InstallDir) { Remove-Item -Recurse -Force $InstallDir }

    Write-Host "==> Building OpenSSL $OpenSslVersion ($Variant, $CrtFlag)"
    $BatchPath = Join-Path $BuildDir "build.cmd"
    $BatchLines = @(
        "@echo off",
        "call `"$VsVars`" || exit /b 1",
        "set `"PATH=$PerlDir;$NasmDir;%PATH%`"",
        "cd /d `"$BuildDir`"",
        "perl `"$Configure`" VC-WIN64A $ConfigFlags --prefix=`"$InstallDir`" --openssldir=`"$InstallDir\ssl`" no-shared no-tests no-docs no-apps no-module no-legacy || exit /b 1",
        "perl -i.bak -pe `"s{/MDd}{$CrtFlag}g; s{/MD}{$CrtFlag}g`" makefile || exit /b 1",
        "nmake build_libs || exit /b 1",
        "nmake install_dev || exit /b 1"
    )
    Set-Content -Path $BatchPath -Value $BatchLines -Encoding ASCII
    & cmd.exe /c "`"$BatchPath`""
    if ($LASTEXITCODE -ne 0) {
        throw "OpenSSL $OpenSslVersion ($Variant) build failed with exit code $LASTEXITCODE"
    }

    foreach ($lib in @("libssl.lib", "libcrypto.lib")) {
        $src = Join-Path $InstallDir "lib\$lib"
        if (-not (Test-Path $src)) {
            $src = Join-Path $InstallDir "lib64\$lib"
        }
        if (-not (Test-Path $src)) {
            throw "Missing built OpenSSL lib ($Variant): $lib"
        }
        Copy-Item -Force $src (Join-Path $OutLibDir $lib)
    }

    if ($StageInclude) {
        $OpenSslIncDst = Join-Path $IncludeDir "openssl"
        if (Test-Path $OpenSslIncDst) { Remove-Item -Recurse -Force $OpenSslIncDst }
        Copy-Item -Recurse -Force (Join-Path $InstallDir "include\openssl") $OpenSslIncDst
    }
}

function Stage-OpenSSL {
    $Stamp = Join-Path $Prefix ".openssl-$OpenSslVersion"
    if (Test-Path $Stamp) {
        Write-Host "==> OpenSSL ($OpenSslVersion) already staged"
        return
    }
    $Archive = Fetch-Archive `
        "https://github.com/openssl/openssl/releases/download/openssl-$OpenSslVersion/openssl-$OpenSslVersion.tar.gz" `
        "openssl-$OpenSslVersion.tar.gz" `
        $OpenSslSha256

    $ExtractDir = Join-Path $WorkDir "openssl-$OpenSslVersion"
    if (Test-Path $ExtractDir) { Remove-Item -Recurse -Force $ExtractDir }
    Write-Host "==> Extracting OpenSSL $OpenSslVersion"
    & tar -xzf $Archive -C $WorkDir
    if ($LASTEXITCODE -ne 0) { throw "tar failed for OpenSSL $OpenSslVersion" }

    Build-OpenSSLVariant -Variant "release" -ConfigFlags "--release" -CrtFlag "/MT" -OutLibDir $LibDir -SrcDir $ExtractDir -StageInclude $true
    Build-OpenSSLVariant -Variant "debug" -ConfigFlags "--debug" -CrtFlag "/MTd" -OutLibDir $DebugLibDir -SrcDir $ExtractDir -StageInclude $false

    Get-ChildItem $Prefix -Filter ".openssl-*" | Remove-Item -Force
    New-Item -ItemType File -Force -Path $Stamp | Out-Null
}

function Stage-Asio {
    $Stamp = Join-Path $Prefix ".asio-$AsioVersion"
    if (Test-Path $Stamp) {
        Write-Host "==> asio ($AsioVersion) already staged"
        return
    }
    $Archive = Fetch-Archive `
        "https://github.com/chriskohlhoff/asio/archive/$AsioVersion.tar.gz" `
        "$AsioVersion.tar.gz" `
        $AsioSha256

    $ExtractDir = Join-Path $WorkDir "asio-$AsioVersion"
    if (Test-Path $ExtractDir) { Remove-Item -Recurse -Force $ExtractDir }
    Write-Host "==> Extracting $AsioVersion"
    & tar -xzf $Archive -C $WorkDir
    if ($LASTEXITCODE -ne 0) { throw "tar failed for asio" }

    Write-Host "==> Patching asio"
    $Patches = Get-ChildItem (Join-Path $OpenVpn3Dir "deps\asio\patches") -Filter "*.patch" | Sort-Object Name
    Push-Location $WorkDir
    try {
        foreach ($patch in $Patches) {
            Write-Host "    applying $($patch.Name)"
            & git apply --ignore-whitespace --directory "asio-$AsioVersion" --unsafe-paths $patch.FullName
            if ($LASTEXITCODE -ne 0) {
                throw "git apply failed for $($patch.Name)"
            }
        }
    } finally {
        Pop-Location
    }

    $AsioDirDst = Join-Path $IncludeDir "asio"
    $AsioHppDst = Join-Path $IncludeDir "asio.hpp"
    if (Test-Path $AsioDirDst) { Remove-Item -Recurse -Force $AsioDirDst }
    if (Test-Path $AsioHppDst) { Remove-Item -Force $AsioHppDst }
    Copy-Item -Recurse -Force (Join-Path $ExtractDir "asio\include\asio") $AsioDirDst
    Copy-Item -Force (Join-Path $ExtractDir "asio\include\asio.hpp") $AsioHppDst
    New-Item -ItemType File -Force -Path $Stamp | Out-Null
}

function Stage-Lwip {
    $PatchFiles = Get-ChildItem (Join-Path $ProjectDir "patches\lwip") -Filter "*.patch" | Sort-Object Name
    $HashInput = ($PatchFiles | ForEach-Object { Get-FileSha256 $_.FullName }) -join ""
    $Bytes = [System.Text.Encoding]::UTF8.GetBytes($HashInput)
    $Sha = [System.Security.Cryptography.SHA256]::Create()
    $PatchHash = ([System.BitConverter]::ToString($Sha.ComputeHash($Bytes)) -replace "-", "").ToLowerInvariant().Substring(0, 12)
    $Stamp = Join-Path $Prefix ".lwip-$LwipVersion-$PatchHash"
    if (Test-Path $Stamp) {
        Write-Host "==> lwIP ($LwipVersion-$PatchHash) already staged"
        return
    }

    $Archive = Fetch-Archive `
        "https://github.com/lwip-tcpip/lwip/archive/refs/tags/$LwipTag.tar.gz" `
        "lwip-$LwipVersion.tar.gz" `
        $LwipSha256

    $ExtractDir = Join-Path $WorkDir "lwip-$LwipTag"
    if (Test-Path $ExtractDir) { Remove-Item -Recurse -Force $ExtractDir }
    Write-Host "==> Extracting lwIP $LwipVersion"
    & tar -xzf $Archive -C $WorkDir
    if ($LASTEXITCODE -ne 0) { throw "tar failed for lwIP" }

    $LwipDst = Join-Path $Prefix "lwip"
    if (Test-Path $LwipDst) { Remove-Item -Recurse -Force $LwipDst }
    New-Item -ItemType Directory -Force -Path $LwipDst | Out-Null
    Copy-Item -Recurse -Force (Join-Path $ExtractDir "src") (Join-Path $LwipDst "src")

    Write-Host "==> Patching lwIP"
    Push-Location $LwipDst
    try {
        foreach ($patch in $PatchFiles) {
            Write-Host "    applying $($patch.Name)"
            & git apply --ignore-whitespace --unsafe-paths -p1 $patch.FullName
            if ($LASTEXITCODE -ne 0) {
                throw "git apply failed for $($patch.Name)"
            }
        }
    } finally {
        Pop-Location
    }

    Get-ChildItem $Prefix -Filter ".lwip-*" | Remove-Item -Force
    New-Item -ItemType File -Force -Path $Stamp | Out-Null
}

if (-not (Test-Path (Join-Path $OpenVpn3Dir "client\ovpncli.hpp"))) {
    Write-Host "==> Initializing openvpn3 submodule"
    & git -C $ProjectDir submodule update --init
    if ($LASTEXITCODE -ne 0) { throw "git submodule update failed" }
}

Stage-VcpkgDeps
Stage-OpenSSL
Stage-Asio
Stage-Lwip

Write-Host "==> Dependencies ready in $Prefix"
