<#
.SYNOPSIS
    Downloads the NVD JSON 2.0 yearly CVE feeds (all years) and extracts them.

.DESCRIPTION
    For each year, the .meta file is checked first. If the extracted JSON already
    exists and its SHA-256 matches the .meta file, the year is skipped. Otherwise the
    .json.zip feed is downloaded, extracted and verified against the .meta SHA-256.

.EXAMPLE
    .\scripts\download_all_feeds.ps1
    .\scripts\download_all_feeds.ps1 -OutputDir D:\nvd_feeds -StartYear 2020
#>
param(
    [string]$OutputDir = "nvd_feeds",
    [int]$StartYear = 2002,
    [int]$EndYear = (Get-Date).Year,
    [string]$BaseUrl = "https://nvd.nist.gov/feeds/json/cve/2.0",
    [switch]$Force
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"  # Much faster Invoke-WebRequest on Windows PowerShell 5.1
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

function Get-MetaSha256([string]$Url) {
    $meta = (Invoke-WebRequest -UseBasicParsing -Uri $Url).Content
    if ($meta -is [byte[]]) { $meta = [Text.Encoding]::ASCII.GetString($meta) }
    foreach ($line in ($meta -split "`r?`n")) {
        if ($line -match '^sha256:([0-9A-Fa-f]{64})') { return $Matches[1].ToUpper() }
    }
    throw "No sha256 found in $Url"
}

New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
$failed = @()

foreach ($year in $StartYear..$EndYear) {
    $name = "nvdcve-2.0-$year"
    $jsonPath = Join-Path $OutputDir "$name.json"
    $zipPath = Join-Path $OutputDir "$name.json.zip"
    try {
        $expected = Get-MetaSha256 "$BaseUrl/$name.meta"

        if (-not $Force -and (Test-Path -LiteralPath $jsonPath)) {
            $actual = (Get-FileHash -LiteralPath $jsonPath -Algorithm SHA256).Hash
            if ($actual -eq $expected) {
                Write-Host "[$year] up to date, skipping"
                continue
            }
        }

        Write-Host "[$year] downloading $name.json.zip"
        Invoke-WebRequest -UseBasicParsing -Uri "$BaseUrl/$name.json.zip" -OutFile $zipPath
        Expand-Archive -LiteralPath $zipPath -DestinationPath $OutputDir -Force
        Remove-Item -LiteralPath $zipPath

        $actual = (Get-FileHash -LiteralPath $jsonPath -Algorithm SHA256).Hash
        if ($actual -ne $expected) { throw "SHA-256 mismatch (expected $expected, got $actual)" }
        Write-Host "[$year] OK"
    }
    catch {
        Write-Warning "[$year] failed: $_"
        Remove-Item -LiteralPath $zipPath -ErrorAction SilentlyContinue
        $failed += $year
    }
}

if ($failed.Count -gt 0) {
    Write-Warning "Failed years: $($failed -join ', ')"
    exit 1
}
Write-Host "All feeds from $StartYear to $EndYear are in $OutputDir"
exit 0
