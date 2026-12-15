<#
.SYNOPSIS
Runs the browser-extension download test against MalwareBazaar hashes.

.DESCRIPTION
Reads SHA256 hashes from the filenames in -HashDir (and optionally a hash
file), opens each MalwareBazaar sample page in the already-running test browser,
clicks its download link, and records whether the extension allowed the file to
reach the download folder.

Start .\Start-TestBrowser.ps1 first, install the extension there, and leave the
browser open.

.EXAMPLE
.\Test-ExtensionDownloads.ps1 -HashDir "$env:USERPROFILE\Desktop\zips"

.EXAMPLE
.\Test-ExtensionDownloads.ps1 -HashDir "$env:USERPROFILE\Desktop\zips" -Limit 5
#>
param(
    [string]$HashDir = (Join-Path $env:USERPROFILE 'Desktop\zips'),

    [string]$HashFile,

    [string]$OutDir = (Join-Path $env:USERPROFILE 'Desktop\extension-downloads'),

    [int]$Port = 9222,

    [int]$TimeoutSeconds = 120,

    [int]$StartTimeoutSeconds = 30,

    [int]$SettleSeconds = 5,

    [int]$DelaySeconds = 3,

    [int]$Limit = 0,

    [ValidateSet('page', 'direct')]
    [string]$Mode = 'page',

    [switch]$NoScreenshots
)

$ErrorActionPreference = 'Stop'
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Push-Location $scriptDir
try {
    if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
        throw @'
Node.js is required. Install it with:
  winget install --id OpenJS.NodeJS.LTS -e --source winget --accept-source-agreements --accept-package-agreements
If winget is unavailable, install the Node.js LTS Windows .msi from:
  https://nodejs.org/en/download
Then close and reopen PowerShell (the old window will not see the new PATH),
verify with: node -v
'@
    }

    if (-not (Test-Path -LiteralPath (Join-Path $scriptDir 'node_modules\playwright-core'))) {
        Write-Host 'Installing playwright-core (no browser download; uses your installed Chrome/Edge)...'
        & npm install --no-audit --no-fund
        if ($LASTEXITCODE -ne 0) {
            throw 'npm install failed.'
        }
    }

    $nodeArgs = @(
        'extension-download-test.js'
        '--hash-dir', $HashDir
        '--out', $OutDir
        '--port', $Port
        '--timeout', $TimeoutSeconds
        '--start-timeout', $StartTimeoutSeconds
        '--settle', $SettleSeconds
        '--delay', $DelaySeconds
        '--mode', $Mode
    )

    if ($HashFile) {
        $nodeArgs += @('--hash-file', $HashFile)
    }
    if ($Limit -gt 0) {
        $nodeArgs += @('--limit', $Limit)
    }
    if ($NoScreenshots) {
        $nodeArgs += '--no-screenshots'
    }

    & node @nodeArgs
    exit $LASTEXITCODE
}
finally {
    Pop-Location
}
