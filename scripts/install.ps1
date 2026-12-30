[CmdletBinding()]
param(
    [string]$Version = "",
    [string]$InstallDir = "",
    [switch]$AddToPath,
    [switch]$LegacyShim
)

$ErrorActionPreference = "Stop"

# Ensure TLS 1.2 for Windows PowerShell 5.1 compatibility
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch {
    # Ignore on platforms where ServicePointManager is managed automatically
}

$Repo = "yingzhongshuoqi/wardcage"
$BinName = "wardcage"

if ([string]::IsNullOrWhiteSpace($InstallDir)) {
    if (-not [string]::IsNullOrWhiteSpace($env:WARDCAGE_INSTALL_DIR)) {
        $InstallDir = $env:WARDCAGE_INSTALL_DIR
    } elseif (-not [string]::IsNullOrWhiteSpace($env:MCP_GUARD_INSTALL_DIR)) {
        $InstallDir = $env:MCP_GUARD_INSTALL_DIR
    } elseif (-not [string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
        $InstallDir = Join-Path $env:LOCALAPPDATA "Programs\wardcage\bin"
    } else {
        $InstallDir = Join-Path $HOME ".local\bin"
    }
}

$CreateLegacyShim = $LegacyShim.IsPresent -or ($env:WARDCAGE_LEGACY_SHIM -eq "1") -or ($env:WARDCAGE_LEGACY_SHIM -eq "true")

function Get-TargetArch {
    try {
        $osArch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToLowerInvariant()
        switch ($osArch) {
            "x64"   { return "amd64" }
            "arm64" { return "arm64" }
        }
    } catch {
        # Fallback to environment variable
    }

    $envArch = "$($env:PROCESSOR_ARCHITECTURE)".ToUpperInvariant()
    switch ($envArch) {
        "AMD64" { return "amd64" }
        "ARM64" { return "arm64" }
        default { throw "Unsupported Windows architecture: $envArch (supported: amd64, arm64)" }
    }
}

function Resolve-ReleaseTag {
    param([string]$RequestedVersion)

    if (-not [string]::IsNullOrWhiteSpace($RequestedVersion)) {
        if ($RequestedVersion.StartsWith("v")) {
            return $RequestedVersion
        }
        return "v$RequestedVersion"
    }

    $envVersion = $env:WARDCAGE_VERSION
    if ([string]::IsNullOrWhiteSpace($envVersion)) {
        $envVersion = $env:MCP_GUARD_VERSION
    }
    if (-not [string]::IsNullOrWhiteSpace($envVersion)) {
        $v = $envVersion.Trim()
        if ($v.StartsWith("v")) {
            return $v
        }
        return "v$v"
    }

    $latestUrl = "https://github.com/$Repo/releases/latest"
    try {
        $req = [System.Net.HttpWebRequest]::Create($latestUrl)
        $req.AllowAutoRedirect = $true
        $req.UserAgent = "wardcage-installer"
        $resp = $req.GetResponse()
        try {
            $finalUri = $resp.ResponseUri.AbsoluteUri
        } finally {
            $resp.Close()
        }
        if ($finalUri -match '/releases/tag/([^/?#]+)$') {
            return $Matches[1]
        }
    } catch {
        # Fallback to GitHub Releases API
    }

    $apiResp = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers @{ "User-Agent" = "wardcage-installer" }
    if ($apiResp -and $apiResp.tag_name) {
        return "$($apiResp.tag_name)"
    }
    throw "Failed to resolve latest release tag from GitHub."
}

function Find-ExpectedChecksum {
    param(
        [string[]]$Lines,
        [string]$AssetName
    )

    foreach ($line in $Lines) {
        if ([string]::IsNullOrWhiteSpace($line)) {
            continue
        }
        if ($line -match '^\s*([0-9a-fA-F]{64})\s+\*?\.?/?(.+?)\s*$') {
            $hash = $Matches[1].ToLowerInvariant()
            $file = $Matches[2].Trim()
            if ($file -eq $AssetName) {
                return $hash
            }
        }
    }
    return $null
}

$arch = Get-TargetArch
$tag = Resolve-ReleaseTag -RequestedVersion $Version
$versionNoV = $tag.TrimStart("v")
$baseUrl = "https://github.com/$Repo/releases/download/$tag"

$tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("wardcage-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null

try {
    $sumsPath = Join-Path $tmpDir "SHA256SUMS.txt"
    Write-Host "==> Fetching checksums for $tag (windows/$arch)..."
    Invoke-WebRequest -Uri "$baseUrl/SHA256SUMS.txt" -OutFile $sumsPath -UseBasicParsing

    $sumLines = Get-Content -Path $sumsPath
    $candidates = @(
        "${BinName}_${tag}_windows_${arch}.zip",
        "${BinName}_${tag}_windows_${arch}.exe",
        "${BinName}_${versionNoV}_windows_${arch}.zip",
        "${BinName}_${versionNoV}_windows_${arch}.exe"
    )

    $assetName = $null
    $expectedSha = $null
    foreach ($candidate in $candidates) {
        $found = Find-ExpectedChecksum -Lines $sumLines -AssetName $candidate
        if ($found) {
            $assetName = $candidate
            $expectedSha = $found
            break
        }
    }

    if (-not $assetName -or -not $expectedSha) {
        throw "No matching asset for windows/$arch found in $tag SHA256SUMS.txt."
    }

    $downloadPath = Join-Path $tmpDir $assetName
    Write-Host "==> Downloading $assetName..."
    Invoke-WebRequest -Uri "$baseUrl/$assetName" -OutFile $downloadPath -UseBasicParsing

    $actualSha = (Get-FileHash -Path $downloadPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualSha -ne $expectedSha) {
        throw "SHA-256 mismatch for ${assetName}: expected $expectedSha, got $actualSha"
    }
    Write-Host "==> Verified SHA-256 ($actualSha)"

    $sourceExe = $null
    if ($assetName.EndsWith(".zip")) {
        $extractDir = Join-Path $tmpDir "extract"
        Expand-Archive -Path $downloadPath -DestinationPath $extractDir -Force
        $exeFile = Get-ChildItem -Path $extractDir -Filter "$BinName.exe" -File -Recurse | Select-Object -First 1
        if (-not $exeFile) {
            throw "Binary '$BinName.exe' not found inside $assetName."
        }
        $sourceExe = $exeFile.FullName
    } else {
        $sourceExe = $downloadPath
    }

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    $targetExe = Join-Path $InstallDir "$BinName.exe"
    $stagedExe = Join-Path $InstallDir (".$BinName." + [System.Guid]::NewGuid().ToString("N") + ".tmp")

    Copy-Item -Path $sourceExe -Destination $stagedExe -Force
    Move-Item -Path $stagedExe -Destination $targetExe -Force

    Write-Host "==> Installed $BinName to $targetExe"

    if ($CreateLegacyShim) {
        $shimExe = Join-Path $InstallDir "mcp-guard.exe"
        $stagedShim = Join-Path $InstallDir (".mcp-guard." + [System.Guid]::NewGuid().ToString("N") + ".tmp")
        Copy-Item -Path $targetExe -Destination $stagedShim -Force
        Move-Item -Path $stagedShim -Destination $shimExe -Force
        Write-Host "==> Created deprecated legacy compatibility shim at $shimExe"
    }

    $currentPathEntries = @()
    if ($env:Path) {
        $currentPathEntries = $env:Path.Split(";") | ForEach-Object { $_.Trim().TrimEnd("\") } | Where-Object { $_ -ne "" }
    }
    $normalizedInstallDir = $InstallDir.Trim().TrimEnd("\")
    $inSessionPath = $currentPathEntries -contains $normalizedInstallDir

    if ($AddToPath) {
        $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
        $userEntries = @()
        if ($userPath) {
            $userEntries = $userPath.Split(";") | ForEach-Object { $_.Trim().TrimEnd("\") } | Where-Object { $_ -ne "" }
        }
        if (-not ($userEntries -contains $normalizedInstallDir)) {
            $newUserPath = if ([string]::IsNullOrWhiteSpace($userPath)) { $InstallDir } else { "$userPath;$InstallDir" }
            [Environment]::SetEnvironmentVariable("Path", $newUserPath, "User")
            Write-Host "==> Added $InstallDir to User PATH."
        } else {
            Write-Host "==> $InstallDir is already in User PATH."
        }
        if (-not $inSessionPath) {
            $env:Path = "$InstallDir;$env:Path"
        }
    } elseif (-not $inSessionPath) {
        Write-Host ""
        Write-Host "Note: $InstallDir is not currently in your PATH."
        Write-Host "Add it for the current session:"
        Write-Host "  `$env:Path = `"$InstallDir;`$env:Path`""
        Write-Host "Or persist it to your User PATH:"
        Write-Host "  [Environment]::SetEnvironmentVariable('Path', ([Environment]::GetEnvironmentVariable('Path', 'User') + ';$InstallDir').Trim(';'), 'User')"
    }

    Write-Host ""
    Write-Host "Compatibility note:"
    Write-Host "  WardCage (wardcage) is the new name for MCP-Guard."
    Write-Host "  Existing mcp-guard.yaml, ~/.mcp-guard, and MCP_GUARD_* env vars remain supported for 2 minor versions."
    if (-not $CreateLegacyShim) {
        Write-Host "  Need a temporary 'mcp-guard.exe' alias? Re-run with -LegacyShim (or WARDCAGE_LEGACY_SHIM=1)."
    }

    Write-Host ""
    Write-Host "Initial MCP config scan:"
    try {
        & $targetExe scan --summary
    } catch {
        # Non-blocking initial scan
    }

    Write-Host ""
    Write-Host "Next steps:"
    Write-Host "  & `"$targetExe`" --version"
    Write-Host "  wardcage setup"
} finally {
    if (Test-Path $tmpDir) {
        Remove-Item -Path $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
