<#
.SYNOPSIS
Starts Chrome or Edge with a dedicated profile and a local DevTools port for the
browser-extension download test.

.DESCRIPTION
The test harness attaches to this browser over the Chrome DevTools Protocol.
Using a dedicated profile keeps your normal browsing profile untouched. Install
the extension under test in this profile once, then log in to MalwareBazaar and
solve the hCaptcha if asked.

.EXAMPLE
.\Start-TestBrowser.ps1 -Browser Chrome
#>
param(
    [ValidateSet('Chrome', 'Edge', 'Brave')]
    [string]$Browser = 'Chrome',

    [string]$ProfileDir = (Join-Path $env:USERPROFILE 'av-extension-profile'),

    [int]$Port = 9222
)

$ErrorActionPreference = 'Stop'

function Find-Browser {
    param([string]$Name)

    $candidates = @()
    if ($Name -eq 'Chrome') {
        if ($env:ProgramFiles) {
            $candidates += Join-Path $env:ProgramFiles 'Google\Chrome\Application\chrome.exe'
        }
        if (${env:ProgramFiles(x86)}) {
            $candidates += Join-Path ${env:ProgramFiles(x86)} 'Google\Chrome\Application\chrome.exe'
        }
        if ($env:LOCALAPPDATA) {
            $candidates += Join-Path $env:LOCALAPPDATA 'Google\Chrome\Application\chrome.exe'
        }
    }
    elseif ($Name -eq 'Brave') {
        if ($env:ProgramFiles) {
            $candidates += Join-Path $env:ProgramFiles 'BraveSoftware\Brave-Browser\Application\brave.exe'
        }
        if (${env:ProgramFiles(x86)}) {
            $candidates += Join-Path ${env:ProgramFiles(x86)} 'BraveSoftware\Brave-Browser\Application\brave.exe'
        }
        if ($env:LOCALAPPDATA) {
            $candidates += Join-Path $env:LOCALAPPDATA 'BraveSoftware\Brave-Browser\Application\brave.exe'
        }
    }
    else {
        if (${env:ProgramFiles(x86)}) {
            $candidates += Join-Path ${env:ProgramFiles(x86)} 'Microsoft\Edge\Application\msedge.exe'
        }
        if ($env:ProgramFiles) {
            $candidates += Join-Path $env:ProgramFiles 'Microsoft\Edge\Application\msedge.exe'
        }
        if ($env:LOCALAPPDATA) {
            $candidates += Join-Path $env:LOCALAPPDATA 'Microsoft\Edge\Application\msedge.exe'
        }
    }

    foreach ($path in $candidates) {
        if ($path -and (Test-Path -LiteralPath $path)) {
            return $path
        }
    }
    return $null
}

function Test-PortOpen {
    param([string]$HostName, [int]$PortNumber)
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $client.Connect($HostName, $PortNumber)
        return $true
    }
    catch {
        return $false
    }
    finally {
        $client.Dispose()
    }
}

$exe = Find-Browser -Name $Browser
if (-not $exe) {
    throw "$Browser was not found. Install it or pass -Browser Edge/Chrome."
}

if (Test-PortOpen -HostName '127.0.0.1' -PortNumber $Port) {
    Write-Host "A browser is already listening on 127.0.0.1:$Port." -ForegroundColor Yellow
    Write-Host 'Use that browser, or close it and rerun this script on a different -Port.'
    exit 0
}

if (-not (Test-Path -LiteralPath $ProfileDir)) {
    New-Item -ItemType Directory -Path $ProfileDir -Force | Out-Null
}

$arguments = @(
    "--remote-debugging-port=$Port"
    "--user-data-dir=`"$ProfileDir`""
    '--no-first-run'
    '--no-default-browser-check'
    'https://bazaar.abuse.ch/'
)

Write-Host "Starting $Browser with:"
Write-Host "  profile: $ProfileDir"
Write-Host "  CDP:      http://127.0.0.1:$Port"
Start-Process -FilePath $exe -ArgumentList $arguments

Write-Host ''
Write-Host 'One-time setup in the browser window:' -ForegroundColor Cyan
Write-Host '  1. Install or enable the browser extension under test in THIS profile.'
Write-Host '  2. Log in to MalwareBazaar if the download link asks for it.'
Write-Host '  3. Complete the hCaptcha checkbox once.'
Write-Host ''
Write-Host 'Keep this browser open, then run .\Test-ExtensionDownloads.ps1 in another PowerShell window.'
