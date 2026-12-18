#Requires -Version 5.1
<#
.SYNOPSIS
    Foundation harness for testing an antivirus product against controlled samples.

.DESCRIPTION
    Acquires samples from MalwareBazaar (or generates a safe EICAR file), stages
    them in a timestamped working directory, records hashes and whether files
    survive staging, optionally scans them with Microsoft Defender and/or a
    custom scanner command, and optionally executes them with a hard timeout.

    SAFETY MODEL
      * Execution is disabled by default.
      * -Execute additionally requires -ConfirmIsolatedVm and a typed phrase.
      * Staged samples and archives are deleted afterwards unless -KeepSamples.
      * Defender detections are collected as a reference signal. Replace
        Get-DefenderDetections with your product's telemetry for real testing.

.PARAMETER Provider
    Eicar          Safe end-to-end pipeline test; no malware is downloaded.
    MalwareBazaar  Real samples; requires a free abuse.ch Auth-Key.

.PARAMETER Query
    MalwareBazaar lookup type: tag, signature, filetype, or hash (SHA256).
    Use filetype (for example exe) to filter by file type.

.PARAMETER QueryValue
    Value for -Query. Defaults to the AgentTesla tag.

.PARAMETER Limit
    Maximum number of samples to acquire (1-500). For -Query filetype exe, if
    the API plus the official recent 48-hour export contain fewer rows than
    requested, the harness filters additional EXE records from common Windows
    malware signature listings. All supplemented records are still checked to
    have file_type 'exe'.

.PARAMETER Skip
    Skip the newest N results before selecting samples. The API returns
    newest first and has no page/offset parameter, so this is how you reach
    later pages of a tag listing. The MalwareBazaar site shows 250 entries
    per page; e.g. msi pages 3-4 are entries 501-1000, so start with
    -Skip 500. Skip + Limit cannot exceed 1000. For -Query filetype, skip is
    applied to the de-duplicated list merged from the API, the recent 48-hour
    export, and (for exe) the signature-listing supplement.

.PARAMETER HashFile
    Text file with one SHA256 per line (blank lines and # comments ignored).
    Bypasses the tag/signature/filetype query; requires -Provider MalwareBazaar.
    Useful when you already know which hashes you have not tested yet.

.PARAMETER WorkRoot
    Root directory for run folders. Defaults to %USERPROFILE%\av-harness.

.PARAMETER AuthKey
    abuse.ch Auth-Key. Defaults to $env:MB_AUTH_KEY. Get one at https://auth.abuse.ch/

.PARAMETER ScanWithDefender
    Run MpCmdRun.exe against each staged file (on-demand scan, no execution).

.PARAMETER ScanCommand
    Custom scanner template containing {file}, e.g.
    'C:\av\avcli.exe scan --path {file}'. The path is quoted automatically.
    Exit code and output are recorded.

.PARAMETER Execute
    Launch the primary staged file. OFF by default. VM only.

.PARAMETER ConfirmIsolatedVm
    Explicit acknowledgement required together with -Execute.

.PARAMETER RunTimeoutSeconds
    Kill the launched process tree after this many seconds (5-3600).

.PARAMETER ThrottleSeconds
    Delay between MalwareBazaar downloads (0-60).

.PARAMETER DownloadOnly
    Download and validate MalwareBazaar ZIP archives without extracting or
    staging them. Skips the 7-Zip/WinRAR requirement and keeps the downloaded
    archives in <run-id>\zips. Cannot be combined with -ScanWithDefender,
    -ScanCommand, or -Execute. Requires -Provider MalwareBazaar.

.PARAMETER KeepSamples
    Keep staged files and downloaded archives after the run.

.PARAMETER KeepOriginalNames
    Do not prefix staged payloads with their sample number. By default each
    primary payload is renamed to 001_<original>.<ext>, 002_..., which makes
    samples easy to identify across a batch and prevents duplicate names.

.PARAMETER Force
    Skip the interactive typed confirmation. Still requires -ConfirmIsolatedVm.

.EXAMPLE
    .\Invoke-AvSampleTest.ps1 -Provider Eicar -ScanWithDefender

.EXAMPLE
    $env:MB_AUTH_KEY = 'YOUR_KEY'
    .\Invoke-AvSampleTest.ps1 -Provider MalwareBazaar -Query signature -QueryValue AgentTesla -Limit 3 -ScanWithDefender -KeepSamples

.EXAMPLE
    # Inside a disposable, snapshotted VM only:
    .\Invoke-AvSampleTest.ps1 -Provider MalwareBazaar -Query hash -QueryValue <sha256> -Execute -ConfirmIsolatedVm

.EXAMPLE
    # The site shows 250 entries per page, so msi pages 3-4 are entries
    # 501-1000. One run can take all 500; payloads are stored as
    # 001_<original>.msi ... 500_<original>.msi inside the run folder:
    .\Invoke-AvSampleTest.ps1 -Provider MalwareBazaar -Query tag -QueryValue msi -Skip 500 -Limit 500 -KeepSamples
    # Add -ScanWithDefender to also scan each staged file.

.EXAMPLE
    # Download only EXE files (file type, not tag), starting with a small pilot batch:
    .\Invoke-AvSampleTest.ps1 -Provider MalwareBazaar -Query filetype -QueryValue exe -Limit 5 -KeepSamples

.EXAMPLE
    # Download the password-protected ZIPs only; do not extract or stage them:
    .\Invoke-AvSampleTest.ps1 -Provider MalwareBazaar -Query filetype -QueryValue exe -Limit 15 -DownloadOnly

.EXAMPLE
    # Get 500 EXE-filetype ZIPs without extracting them. The API returns only
    # about 100 rows and the recent 48-hour export may contain fewer than 500
    # EXE records, so common Windows malware signature listings supplement it:
    .\Invoke-AvSampleTest.ps1 -Provider MalwareBazaar -Query filetype -QueryValue exe -Limit 500 -DownloadOnly

.EXAMPLE
    # Skip the 100 newest EXE rows that were already downloaded and take the
    # next 500 file-type/export/signature-supplement candidates:
    .\Invoke-AvSampleTest.ps1 -Provider MalwareBazaar -Query filetype -QueryValue exe -Skip 100 -Limit 500 -DownloadOnly

.EXAMPLE
    # More reliable when the listing shifts: paste the SHA256 values from the
    # pages you still need into a file, one per line.
    .\Invoke-AvSampleTest.ps1 -Provider MalwareBazaar -HashFile .\msi-leftovers.txt -Limit 20

.NOTES
    Requirements: Windows, PowerShell 5.1+, and for the default extraction
    pipeline 7-Zip or WinRAR. 7-Zip is preferred when both are installed;
    WinRAR is used as the fallback. -DownloadOnly skips extraction and does not
    require an archive tool.
    MalwareBazaar archives are ZIP files encrypted with the password 'infected'.
    Reports go to <WorkRoot>\<runId>\reports.

    This tool handles live malware. Use only systems and samples you are
    authorized to test. Never run it on a production workstation.
#>
[CmdletBinding()]
param(
    [ValidateSet('Eicar', 'MalwareBazaar')]
    [string]$Provider = 'Eicar',

    [ValidateSet('tag', 'signature', 'filetype', 'hash')]
    [string]$Query = 'tag',

    [string]$QueryValue = 'AgentTesla',

    [ValidateRange(1, 500)]
    [int]$Limit = 2,

    [ValidateRange(0, 999)]
    [int]$Skip = 0,

    [string]$WorkRoot = (Join-Path $env:USERPROFILE 'av-harness'),

    [string]$AuthKey = $env:MB_AUTH_KEY,

    [string]$HashFile,

    [switch]$ScanWithDefender,

    [string]$ScanCommand,

    [switch]$Execute,

    [switch]$ConfirmIsolatedVm,

    [ValidateRange(5, 3600)]
    [int]$RunTimeoutSeconds = 30,

    [ValidateRange(0, 60)]
    [int]$ThrottleSeconds = 3,

    [switch]$DownloadOnly,

    [switch]$KeepSamples,

    [switch]$KeepOriginalNames,

    [switch]$Force
)

function Write-Stage {
    param([string]$Message)
    Write-Host ''
    Write-Host ('== {0}' -f $Message) -ForegroundColor Cyan
}

function Write-Note {
    param(
        [string]$Message,
        [string]$Color = 'Yellow'
    )
    Write-Host ('   {0}' -f $Message) -ForegroundColor $Color
}

function Get-ArchiveTool {
    $sevenZipPaths = @()
    if ($env:ProgramFiles) { $sevenZipPaths += (Join-Path $env:ProgramFiles '7-Zip\7z.exe') }
    if (${env:ProgramFiles(x86)}) { $sevenZipPaths += (Join-Path ${env:ProgramFiles(x86)} '7-Zip\7z.exe') }
    if ($env:LOCALAPPDATA) { $sevenZipPaths += (Join-Path $env:LOCALAPPDATA 'Programs\7-Zip\7z.exe') }

    foreach ($candidate in $sevenZipPaths) {
        if (Test-Path -LiteralPath $candidate) {
            return [pscustomobject]@{ Name = '7-Zip'; Path = $candidate }
        }
    }
    $sevenZip = Get-Command '7z.exe' -ErrorAction SilentlyContinue
    if ($sevenZip) {
        return [pscustomobject]@{ Name = '7-Zip'; Path = $sevenZip.Source }
    }

    $winRarPaths = @()
    if ($env:ProgramFiles) { $winRarPaths += (Join-Path $env:ProgramFiles 'WinRAR\WinRAR.exe') }
    if (${env:ProgramFiles(x86)}) { $winRarPaths += (Join-Path ${env:ProgramFiles(x86)} 'WinRAR\WinRAR.exe') }

    foreach ($candidate in $winRarPaths) {
        if (Test-Path -LiteralPath $candidate) {
            return [pscustomobject]@{ Name = 'WinRAR'; Path = $candidate }
        }
    }
    $winRar = Get-Command 'WinRAR.exe' -ErrorAction SilentlyContinue
    if ($winRar) {
        return [pscustomobject]@{ Name = 'WinRAR'; Path = $winRar.Source }
    }

    throw 'No ZIP extractor found. Install 7-Zip (winget install --id 7zip.7zip) or WinRAR.'
}

function Expand-WithArchiveTool {
    param(
        [pscustomobject]$Tool,
        [string]$ZipPath,
        [string]$Destination
    )

    if ($Tool.Name -eq 'WinRAR') {
        # WinRAR is a GUI process and can wait on a hidden dialog, so enforce a timeout.
        $arguments = 'x -pinfected -o+ -y -inul "{0}" "{1}\"' -f $ZipPath, $Destination
        $process = Start-Process -FilePath $Tool.Path -ArgumentList $arguments -PassThru -WindowStyle Hidden
        $timeoutMs = 180000
        if (-not $process.WaitForExit($timeoutMs)) {
            try { & taskkill.exe /PID $process.Id /T /F 2>$null | Out-Null } catch { }
            try { $process.Kill() } catch { }
            throw ('WinRAR timed out after {0} seconds extracting {1}. Install 7-Zip for reliable non-interactive extraction.' -f ($timeoutMs / 1000), (Split-Path -Leaf $ZipPath))
        }
        return [pscustomobject]@{
            ExitCode = $process.ExitCode
            Output   = @()
        }
    }

    $output = @(& $Tool.Path x $ZipPath ('-o' + $Destination) '-pinfected' '-y' '-bso0' '-bsp0' 2>&1)
    return [pscustomobject]@{
        ExitCode = $LASTEXITCODE
        Output   = $output
    }
}

function Test-ZipFile {
    param([string]$FilePath)

    $stream = [System.IO.File]::OpenRead($FilePath)
    try {
        $byte1 = $stream.ReadByte()
        $byte2 = $stream.ReadByte()
    } finally {
        $stream.Dispose()
    }
    return ($byte1 -eq 0x50 -and $byte2 -eq 0x4B)
}

function New-RunLayout {
    $runId = Get-Date -Format 'yyyyMMdd-HHmmss'
    $script:RunDir = Join-Path $WorkRoot $runId
    $script:ZipsDir = Join-Path $script:RunDir 'zips'
    $script:SamplesDir = Join-Path $script:RunDir 'samples'
    $script:ReportsDir = Join-Path $script:RunDir 'reports'

    foreach ($directory in @($script:RunDir, $script:ZipsDir, $script:SamplesDir, $script:ReportsDir)) {
        New-Item -ItemType Directory -Path $directory -Force | Out-Null
    }
    return $script:RunDir
}

function Assert-ExecutionGates {
    Write-Host ''
    Write-Host '  EXECUTION MODE REQUESTED' -ForegroundColor Red
    Write-Host '  Live samples will be launched. This is only acceptable in a' -ForegroundColor Red
    Write-Host '  disposable VM with a snapshot and no production network access.' -ForegroundColor Red
    Write-Note 'This script does not create the snapshot. Take it before continuing.' 'Red'

    if (-not $ConfirmIsolatedVm) {
        throw 'Refusing to execute: pass -ConfirmIsolatedVm only inside a disposable, snapshotted VM.'
    }

    $fingerprint = 'unknown'
    try {
        $computer = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
        $fingerprint = ('{0} {1}' -f $computer.Manufacturer, $computer.Model).Trim()
    } catch { }

    $vmPattern = 'VMware|VirtualBox|Virtual Machine|Hyper-V|Parallels|QEMU|KVM|Xen|Bochs|bhyve|Amazon EC2|Google Compute'
    if ($fingerprint -match $vmPattern) {
        Write-Note ('Virtualization fingerprint: {0}' -f $fingerprint) 'Green'
    } else {
        Write-Note ('WARNING: no VM fingerprint detected ({0}).' -f $fingerprint) 'Red'
        Write-Note 'If this is bare metal, stop now and move to a disposable VM.' 'Red'
    }

    $adapters = @()
    try { $adapters = @(Get-NetAdapter -ErrorAction Stop | Where-Object { $_.Status -eq 'Up' }) } catch { }
    if ($adapters.Count -gt 0) {
        $names = ($adapters | ForEach-Object { $_.Name }) -join ', '
        Write-Note ('WARNING: active network adapters: {0}' -f $names) 'Red'
        Write-Note 'Detonate with egress blocked or on a host-only network.' 'Red'
    }

    $isAdmin = $false
    try {
        $principal = New-Object Security.Principal.WindowsPrincipal -ArgumentList ([Security.Principal.WindowsIdentity]::GetCurrent())
        $isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { }
    if ($isAdmin) {
        Write-Note 'Running elevated. Samples do not need admin; least privilege is safer.' 'Yellow'
    }

    if (-not $Force) {
        $answer = Read-Host 'Type exactly RUN MALWARE to continue (anything else aborts)'
        if ($answer -cne 'RUN MALWARE') { throw 'Aborted by operator.' }
    }
}
function Invoke-MbApi {
    param([hashtable]$Body)

    if ([string]::IsNullOrWhiteSpace($script:AuthKey)) {
        throw 'MalwareBazaar requires an Auth-Key (free): https://auth.abuse.ch/'
    }

    $headers = @{ 'Auth-Key' = $script:AuthKey }
    try {
        $response = Invoke-RestMethod -Uri $script:MbApi -Method Post -Body $Body -Headers $headers -UserAgent 'av-harness-foundation/0.1'
    } catch {
        $status = 0
        if ($_.Exception.Response) {
            try { $status = [int]$_.Exception.Response.StatusCode } catch { }
        }

        $detail = ''
        if ($_.ErrorDetails -and $_.ErrorDetails.Message) {
            $detail = [string]$_.ErrorDetails.Message
        } elseif ($_.Exception.Response) {
            try {
                $stream = $_.Exception.Response.GetResponseStream()
                $reader = New-Object System.IO.StreamReader($stream)
                $detail = $reader.ReadToEnd()
                $reader.Dispose()
            } catch { }
        }
        if (-not [string]::IsNullOrWhiteSpace($detail)) {
            $detail = $detail.Trim()
            if ($detail.Length -gt 500) { $detail = $detail.Substring(0, 500) + '...' }
        }

        if ($status -eq 502) {
            $hint = 'MalwareBazaar returned 502 Bad Gateway. The community API can fail when limit=1000 is requested; use -Skip 0 -Limit 500 (newest batch) or -HashFile, and retry if the service is temporarily down.'
            if (-not [string]::IsNullOrWhiteSpace($detail)) {
                $hint += ' Server response: ' + $detail
            }
            throw $hint
        }
        if (-not [string]::IsNullOrWhiteSpace($detail)) {
            throw ('MalwareBazaar rejected the request: {0}' -f $detail)
        }
        throw
    }

    if ($response.query_status -ne 'ok') {
        $queryStatus = [string]$response.query_status
        $hint = ''
        if ($queryStatus -eq 'error') {
            $hint = ' For EXE files use -Query filetype -QueryValue exe instead of a tag query. If the error persists, verify the Auth-Key and query value, then retry.'
        } elseif ($queryStatus -eq 'tag_not_found') {
            $hint = ' Check the tag name; for file types such as EXE use -Query filetype -QueryValue exe.'
        } elseif ($queryStatus -in @('unknown_auth_key', 'unauthorized', 'no_api_key')) {
            $hint = ' Check or regenerate the abuse.ch Auth-Key at https://auth.abuse.ch/.'
        }
        throw ('MalwareBazaar query failed: {0}{1}' -f $queryStatus, $hint)
    }
    return $response.data
}

function Save-MalwareBazaarSample {
    param(
        [string]$Sha256,
        [object]$Metadata,
        [int]$Id,
        [int]$Total
    )

    $zipPath = Join-Path $script:ZipsDir ($Sha256 + '.zip')
    $shortHash = $Sha256.Substring(0, 12)

    $label = 'unknown'
    if ($Metadata -and $Metadata.signature) { $label = [string]$Metadata.signature }
    Write-Note ('[{0}/{1}] downloading {2} ({3})' -f $Id, $Total, $shortHash, $label) 'Gray'

    try {
        $headers = @{ 'Auth-Key' = $script:AuthKey }
        $download = @{ query = 'get_file'; sha256_hash = $Sha256 }
        Invoke-WebRequest -Uri $script:MbApi -Method Post -Body $download -Headers $headers -UserAgent 'av-harness-foundation/0.1' -OutFile $zipPath

        if (-not (Test-ZipFile -FilePath $zipPath)) {
            $message = Get-Content -LiteralPath $zipPath -Raw -ErrorAction SilentlyContinue
            throw ('Server did not return a ZIP. Response: {0}' -f $message)
        }
    } catch {
        $statusCode = 0
        if ($_.Exception.Response) {
            try { $statusCode = [int]$_.Exception.Response.StatusCode } catch { }
        }
        $detail = ''
        if ($_.ErrorDetails -and $_.ErrorDetails.Message) {
            $detail = [string]$_.ErrorDetails.Message
        } elseif ($_.Exception.Response) {
            try {
                $stream = $_.Exception.Response.GetResponseStream()
                $reader = New-Object System.IO.StreamReader($stream)
                $detail = $reader.ReadToEnd()
                $reader.Dispose()
            } catch { }
        }
        if ([string]::IsNullOrWhiteSpace($detail) -and (Test-Path -LiteralPath $zipPath)) {
            $detail = Get-Content -LiteralPath $zipPath -Raw -ErrorAction SilentlyContinue
        }
        if (-not [string]::IsNullOrWhiteSpace($detail)) {
            $detail = $detail.Trim()
            if ($detail.Length -gt 300) { $detail = $detail.Substring(0, 300) + '...' }
        }

        $message = 'Download failed for {0}: {1}' -f $shortHash, $_.Exception.Message
        if (-not [string]::IsNullOrWhiteSpace($detail)) {
            $message += ' | ' + $detail
        }
        Write-Note $message 'Red'
        if ($statusCode -eq 403 -and $detail -match '(?i)Helxis|DANGEROUS CONTENT BLOCKED|Endpoint Protection|threat was found in a file from this address') {
            if (-not $script:BlockedDownloadHintShown) {
                Write-Note 'Hint: The local endpoint protection blocked this download (HTTP 403), not MalwareBazaar. In the isolated test VM, allow mb-api.abuse.ch and PowerShell in the endpoint product (or temporarily pause protection during acquisition), then restore protection before testing.' 'Yellow'
                $script:BlockedDownloadHintShown = $true
            }
        }
        if ($statusCode -eq 429) {
            if (-not $script:RateLimitHintShown) {
                Write-Note 'Hint: MalwareBazaar allows each sample to be downloaded only twice per Auth-Key per day. Requests blocked locally by endpoint protection still count. Use different/older hashes or wait for the limit to reset; re-running the same list will not work.' 'Yellow'
                $script:RateLimitHintShown = $true
            }
        }

        if (Test-Path -LiteralPath $zipPath) {
            Remove-Item -LiteralPath $zipPath -Force -ErrorAction SilentlyContinue
        }
        return $null
    }

    $md5 = ''
    $sha1 = ''
    $fileName = ''
    $fileType = ''
    $signature = ''
    $tags = ''
    $firstSeen = ''
    $reporter = ''
    if ($Metadata) {
        $md5 = [string]$Metadata.md5_hash
        $sha1 = [string]$Metadata.sha1_hash
        $fileName = [string]$Metadata.file_name
        $fileType = [string]$Metadata.file_type
        $signature = [string]$Metadata.signature
        $tags = (($Metadata.tags) -join ',')
        $firstSeen = [string]$Metadata.first_seen
        $reporter = [string]$Metadata.reporter
    }

    return [pscustomobject]@{
        Id                = $Id
        Source            = 'MalwareBazaar'
        Sha256            = $Sha256
        Md5               = $md5
        Sha1              = $sha1
        FileName          = $fileName
        FileType          = $fileType
        Signature         = $signature
        Tags              = $tags
        FirstSeen         = $firstSeen
        Reporter          = $reporter
        ZipPath           = $zipPath
        StagedFileName    = $null
        OriginalStagedName = $null
        ExtractDir        = $null
        StagedFiles       = @()
        RemainingFiles    = 0
        HashMatch         = $null
        StagingDetections = @()
        StagingError      = $null
        Scan              = @()
        Execution         = $null
        ExecutionSkipReason = $null
    }
}

function Get-MalwareBazaarExportField {
    param(
        $Entry,
        [string]$Name
    )

    if ($null -eq $Entry) { return $null }
    if ($Entry -is [string] -or $Entry -is [ValueType]) { return $null }

    if ($Entry -is [System.Collections.IDictionary]) {
        foreach ($key in @($Entry.Keys)) {
            if ([string]$key -ieq $Name) { return $Entry[$key] }
        }
        return $null
    }

    foreach ($prop in @($Entry.PSObject.Properties)) {
        if ($prop.Name -ieq $Name) { return $prop.Value }
    }
    return $null
}

function Add-MalwareBazaarExportEntries {
    param(
        $Node,
        [string]$KeyHint,
        [int]$Depth,
        [System.Collections.ArrayList]$OutList
    )

    if ($null -eq $Node -or $Depth -gt 8) { return }
    if ($Node -is [string] -or $Node -is [ValueType]) { return }

    if ($Node -is [System.Collections.IDictionary]) {
        $sha = [string](Get-MalwareBazaarExportField -Entry $Node -Name 'sha256_hash')
        $typeField = Get-MalwareBazaarExportField -Entry $Node -Name 'file_type'
        if ($null -eq $typeField) {
            $typeField = Get-MalwareBazaarExportField -Entry $Node -Name 'file_type_guess'
        }
        if ($sha -match '^[0-9a-fA-F]{64}$' -or $null -ne $typeField) {
            if ($sha -notmatch '^[0-9a-fA-F]{64}$' -and $KeyHint -match '^[0-9a-fA-F]{64}$') {
                $Node['sha256_hash'] = $KeyHint
            }
            [void]$OutList.Add($Node)
            return
        }

        foreach ($key in @($Node.Keys)) {
            $hint = ''
            if ([string]$key -match '^[0-9a-fA-F]{64}$') { $hint = [string]$key }
            Add-MalwareBazaarExportEntries -Node $Node[$key] -KeyHint $hint -Depth ($Depth + 1) -OutList $OutList
        }
        return
    }

    if ($Node -is [System.Collections.IEnumerable]) {
        foreach ($item in $Node) {
            Add-MalwareBazaarExportEntries -Node $item -KeyHint $KeyHint -Depth ($Depth + 1) -OutList $OutList
        }
        return
    }

    $sha = [string](Get-MalwareBazaarExportField -Entry $Node -Name 'sha256_hash')
    $typeField = Get-MalwareBazaarExportField -Entry $Node -Name 'file_type'
    if ($null -eq $typeField) {
        $typeField = Get-MalwareBazaarExportField -Entry $Node -Name 'file_type_guess'
    }
    if ($sha -match '^[0-9a-fA-F]{64}$' -or $null -ne $typeField) {
        if ($sha -notmatch '^[0-9a-fA-F]{64}$' -and $KeyHint -match '^[0-9a-fA-F]{64}$') {
            $Node | Add-Member -NotePropertyName 'sha256_hash' -NotePropertyValue $KeyHint -Force
        }
        [void]$OutList.Add($Node)
        return
    }

    foreach ($prop in @($Node.PSObject.Properties)) {
        $hint = ''
        if ($prop.Name -match '^[0-9a-fA-F]{64}$') { $hint = $prop.Name }
        Add-MalwareBazaarExportEntries -Node $prop.Value -KeyHint $hint -Depth ($Depth + 1) -OutList $OutList
    }
}

function ConvertFrom-MalwareBazaarExportJson {
    param([string]$Text)

    $serializer = $null
    try {
        Add-Type -AssemblyName System.Web.Extensions -ErrorAction Stop
        $serializer = New-Object System.Web.Script.Serialization.JavaScriptSerializer
        $serializer.MaxJsonLength = [int]::MaxValue
    } catch {
        $serializer = $null
    }

    if ($null -ne $serializer) {
        try {
            return $serializer.DeserializeObject($Text)
        } catch {
            throw 'MalwareBazaar recent export could not be parsed as JSON.'
        }
    }

    try {
        return ($Text | ConvertFrom-Json)
    } catch {
        throw 'MalwareBazaar recent export could not be parsed as JSON.'
    }
}

function Get-MalwareBazaarRecentExport {
    $encodedKey = [uri]::EscapeDataString($script:AuthKey)
    $uri = 'https://mb-api.abuse.ch/v2/files/exports/{0}/recent.json' -f $encodedKey
    # The export endpoint serves JSON as application/octet-stream, so
    # Invoke-RestMethod may return raw text instead of parsed objects. Read the
    # body ourselves and flatten array or hash-keyed export shapes.
    try {
        $response = Invoke-WebRequest -Uri $uri -Method Get -UserAgent 'av-harness-foundation/0.1' -TimeoutSec 120 -UseBasicParsing
    } catch {
        $status = 0
        if ($_.Exception.Response) {
            try { $status = [int]$_.Exception.Response.StatusCode } catch { }
        }
        if ($status -gt 0) {
            throw ('Could not fetch the MalwareBazaar recent export (HTTP {0}). The Auth-Key may not be accepted for the export endpoint, or the endpoint may be temporarily unavailable.' -f $status)
        }
        throw 'Could not fetch the MalwareBazaar recent export. Check network connectivity and the Auth-Key.'
    }

    $content = $response.Content
    if ($null -eq $content) { $content = '' }
    if ($content -is [byte[]]) {
        $text = [System.Text.Encoding]::UTF8.GetString($content)
    } elseif ($content -is [string]) {
        $text = $content
    } else {
        $text = ''
    }

    $text = $text.TrimStart([char[]]@(0xFEFF, 0x20, 0x09, 0x0D, 0x0A))
    if (-not $text) { throw 'MalwareBazaar recent export was empty.' }
    if ($text[0] -ne '[' -and $text[0] -ne '{') {
        throw 'MalwareBazaar recent export did not return JSON.'
    }

    $parsed = ConvertFrom-MalwareBazaarExportJson -Text $text
    $outList = New-Object System.Collections.ArrayList
    Add-MalwareBazaarExportEntries -Node $parsed -KeyHint '' -Depth 0 -OutList $outList
    if ($outList.Count -eq 0) {
        throw 'MalwareBazaar recent export did not contain any recognizable sample records.'
    }
    return @($outList.ToArray())
}

function Get-MalwareBazaarRecentFileTypeEntries {
    param([string]$FileType)

    $wanted = $FileType.Trim().ToLowerInvariant()
    $entries = @(Get-MalwareBazaarRecentExport)
    $matchingEntries = @()
    foreach ($entry in $entries) {
        if ($null -eq $entry) { continue }
        $sha256 = ([string](Get-MalwareBazaarExportField -Entry $entry -Name 'sha256_hash')).Trim().ToLowerInvariant()
        if ($sha256 -notmatch '^[0-9a-f]{64}$') { continue }

        $entryType = ([string](Get-MalwareBazaarExportField -Entry $entry -Name 'file_type')).Trim()
        if ([string]::IsNullOrWhiteSpace($entryType)) {
            $entryType = ([string](Get-MalwareBazaarExportField -Entry $entry -Name 'file_type_guess')).Trim()
        }
        if ($entryType.ToLowerInvariant() -ne $wanted) { continue }
        $matchingEntries += $entry
    }

    Write-Note ('Recent export: {0} sample records, {1} matched file type "{2}".' -f $entries.Count, $matchingEntries.Count, $FileType) 'Gray'
    if ($matchingEntries.Count -eq 0) {
        $observed = @()
        foreach ($entry in $entries) {
            $entryType = ([string](Get-MalwareBazaarExportField -Entry $entry -Name 'file_type')).Trim()
            if ([string]::IsNullOrWhiteSpace($entryType)) {
                $entryType = ([string](Get-MalwareBazaarExportField -Entry $entry -Name 'file_type_guess')).Trim()
            }
            if ([string]::IsNullOrWhiteSpace($entryType)) { $entryType = '<empty>' }
            $observed += $entryType.ToLowerInvariant()
        }
        $summary = @($observed | Group-Object | Sort-Object Count -Descending | Select-Object -First 8 | ForEach-Object { '{0}={1}' -f $_.Name, $_.Count })
        if ($summary.Count -gt 0) {
            Write-Note ('Observed export types: {0}' -f ($summary -join ', ')) 'Yellow'
        }
    }
    return $matchingEntries
}

function Get-MalwareBazaarSignatureFileTypeEntries {
    param(
        [string]$FileType,
        [int]$WantedCount,
        [hashtable]$ExcludeHashes
    )

    $wanted = $FileType.Trim().ToLowerInvariant()
    $signatures = @(
        'AgentTesla', 'LummaStealer', 'RedLineStealer', 'AsyncRAT', 'FormBook',
        'Remcos', 'SnakeKeylogger', 'LokiBot', 'njRAT', 'QuasarRAT',
        'DCRat', 'Amadey', 'Smoke Loader', 'GuLoader', 'XWorm',
        'VenomRAT', 'NanoCore', 'RaccoonStealer', 'Vidar', 'StealC',
        'MetaStealer', 'RisePro', 'Aurora Stealer', 'Warzone RAT', 'AZORult',
        'Pony', 'Qakbot', 'Emotet', 'TrickBot', 'Dridex',
        'IcedID', 'Cobalt Strike', 'Meterpreter', 'Ducktail', 'MassLogger',
        'HawkEye', 'KPOT Stealer', 'PrivateLoader', 'SocGholish', 'Latrodectus',
        'Pikabot', 'DarkGate'
    )

    $supplement = @()
    $queried = 0
    $failed = 0
    foreach ($signature in $signatures) {
        if ($supplement.Count -ge $WantedCount) { break }
        $queried++
        try {
            $rows = @(Invoke-MbApi -Body @{ query = 'get_siginfo'; signature = $signature; limit = 500 })
        } catch {
            $failed++
            continue
        }

        foreach ($entry in $rows) {
            if ($null -eq $entry) { continue }
            $hash = ([string]$entry.sha256_hash).Trim().ToLowerInvariant()
            if ($hash -notmatch '^[0-9a-f]{64}$') { continue }
            if ($ExcludeHashes.ContainsKey($hash)) { continue }
            $entryType = ([string]$entry.file_type).Trim().ToLowerInvariant()
            if ($entryType -ne $wanted) { continue }

            $ExcludeHashes[$hash] = $true
            $supplement += $entry
            if ($supplement.Count -ge $WantedCount) { break }
        }
    }

    Write-Note ('Signature supplement: checked {0} common Windows malware signatures ({1} unavailable), added {2} unique file type "{3}" candidates.' -f $queried, $failed, $supplement.Count, $FileType) 'Gray'
    return $supplement
}

function Get-MalwareBazaarSamples {
    if ($Query -eq 'hash' -and $Skip -gt 0) {
        throw '-Skip is not valid with -Query hash.'
    }
    if ($Query -ne 'hash' -and ($Skip + $Limit) -gt 1000) {
        throw '-Skip + -Limit cannot exceed 1000 (MalwareBazaar maximum).'
    }

    $fetchLimit = $Limit
    if ($Query -ne 'hash') { $fetchLimit = $Skip + $Limit }

    switch ($Query) {
        'tag' {
            $body = @{ query = 'get_taginfo'; tag = $QueryValue; limit = $fetchLimit }
        }
        'signature' {
            $body = @{ query = 'get_siginfo'; signature = $QueryValue; limit = $fetchLimit }
        }
        'filetype' {
            $body = @{ query = 'get_file_type'; file_type = $QueryValue; limit = $fetchLimit }
        }
        'hash' {
            if ($QueryValue -notmatch '^[A-Fa-f0-9]{64}$') {
                throw '-Query hash requires a SHA256 (64 hex characters).'
            }
            $body = @{ query = 'get_info'; hash = $QueryValue.ToLowerInvariant() }
        }
        default {
            throw ('Unsupported -Query: {0}' -f $Query)
        }
    }

    Write-Note ('Query {0}: {1}' -f $Query, $QueryValue) 'Gray'
    $data = @(Invoke-MbApi -Body $body)
    if ($data.Count -eq 0) {
        throw 'MalwareBazaar returned no samples for that query.'
    }

    if ($Query -eq 'filetype' -and $data.Count -lt $fetchLimit) {
        Write-Note ('MalwareBazaar returned {0} of {1} requested entries for get_file_type; checking the recent 48-hour export for more.' -f $data.Count, $fetchLimit) 'Yellow'
        $exportEntries = @()
        try {
            $exportEntries = @(Get-MalwareBazaarRecentFileTypeEntries -FileType $QueryValue)
        } catch {
            Write-Note ('Recent export fallback failed: {0}' -f $_.Exception.Message) 'Yellow'
        }

        $merged = @()
        $seen = @{}
        foreach ($entry in @($data + $exportEntries)) {
            if ($null -eq $entry) { continue }
            $hash = ([string]$entry.sha256_hash).ToLowerInvariant()
            if ($hash -notmatch '^[0-9a-f]{64}$') { continue }
            if ($seen.ContainsKey($hash)) { continue }
            $seen[$hash] = $true
            $merged += $entry
        }
        Write-Note ('API + recent export filetype candidates: {0}.' -f $merged.Count) 'Gray'
        if ($QueryValue.Trim().ToLowerInvariant() -eq 'exe' -and $merged.Count -lt $fetchLimit) {
            $needed = $fetchLimit - $merged.Count
            Write-Note ('The 48-hour export does not contain enough EXE records; supplementing {0} more from common Windows malware signature listings.' -f $needed) 'Yellow'
            $supplement = @(Get-MalwareBazaarSignatureFileTypeEntries -FileType $QueryValue -WantedCount $needed -ExcludeHashes $seen)
            $merged += $supplement
        }
        Write-Note ('Combined filetype candidates: {0}.' -f $merged.Count) 'Gray'
        $data = $merged
    }

    if ($Query -eq 'hash') {
        $selected = @($data | Select-Object -First 1)
    } else {
        $selected = @($data | Select-Object -Skip $Skip -First $Limit)
        if ($selected.Count -eq 0) {
            throw ('No samples left after skipping {0} (only {1} candidates available).' -f $Skip, $data.Count)
        }
        if ($selected.Count -lt $Limit) {
            Write-Note ('Only {0} of {1} requested samples are available for this query.' -f $selected.Count, $Limit) 'Yellow'
        }
    }

    $samples = @()
    foreach ($entry in $selected) {
        $sha256 = ([string]$entry.sha256_hash).ToLowerInvariant()
        if ($sha256 -notmatch '^[0-9a-f]{64}$') {
            Write-Note 'Skipping entry without a valid SHA256.' 'Yellow'
            continue
        }

        $sample = Save-MalwareBazaarSample -Sha256 $sha256 -Metadata $entry -Id ($samples.Count + 1) -Total $selected.Count
        if ($sample) { $samples += $sample }

        if ($samples.Count -lt $selected.Count -and $ThrottleSeconds -gt 0) {
            Start-Sleep -Seconds $ThrottleSeconds
        }
    }

    if ($samples.Count -eq 0) {
        throw 'No samples could be downloaded.'
    }
    return $samples
}

function Read-HashList {
    param([string]$FilePath)

    if (-not (Test-Path -LiteralPath $FilePath)) {
        throw ('-HashFile not found: {0}' -f $FilePath)
    }

    $hashes = @()
    foreach ($line in @(Get-Content -LiteralPath $FilePath -ErrorAction Stop)) {
        $candidate = $line.Trim()
        if (-not $candidate) { continue }
        if ($candidate.StartsWith('#')) { continue }

        if ($candidate -match '^[A-Fa-f0-9]{64}$') {
            $hashes += $candidate.ToLowerInvariant()
        } else {
            Write-Note ('Ignoring non-SHA256 line: {0}' -f $candidate) 'Yellow'
        }
    }
    return @($hashes | Select-Object -Unique)
}

function Get-MalwareBazaarHashSamples {
    $hashes = @(Read-HashList -FilePath $HashFile)
    if ($hashes.Count -eq 0) {
        throw ('No SHA256 hashes found in {0}.' -f $HashFile)
    }

    $selected = @($hashes | Select-Object -Skip $Skip -First $Limit)
    if ($selected.Count -eq 0) {
        throw ('No hashes left after skipping {0}.' -f $Skip)
    }

    Write-Note ('Hash file: {0} ({1} selected of {2})' -f $HashFile, $selected.Count, $hashes.Count) 'Gray'

    $samples = @()
    foreach ($sha256 in $selected) {
        $sample = Save-MalwareBazaarSample -Sha256 $sha256 -Metadata $null -Id ($samples.Count + 1) -Total $selected.Count
        if ($sample) { $samples += $sample }

        if ($samples.Count -lt $selected.Count -and $ThrottleSeconds -gt 0) {
            Start-Sleep -Seconds $ThrottleSeconds
        }
    }

    if ($samples.Count -eq 0) {
        throw 'No samples could be downloaded.'
    }
    return $samples
}

function Get-EicarSample {
    return [pscustomobject]@{
        Id                = 1
        Source            = 'Eicar'
        Sha256            = $null
        Md5               = $null
        Sha1              = $null
        FileName          = 'eicar.com'
        FileType          = 'text'
        Signature         = 'EICAR test file'
        Tags              = 'test'
        FirstSeen         = $null
        Reporter          = $null
        ZipPath           = $null
        StagedFileName    = $null
        OriginalStagedName = $null
        ExtractDir        = $null
        StagedFiles       = @()
        RemainingFiles    = 0
        HashMatch         = $null
        StagingDetections = @()
        StagingError      = $null
        Scan              = @()
        Execution         = $null
        ExecutionSkipReason = $null
    }
}

function Get-SampleFiles {
    param([string]$Directory)

    $items = @()
    if (-not (Test-Path -LiteralPath $Directory)) { return $items }

    $files = @(Get-ChildItem -LiteralPath $Directory -Recurse -File -Force -ErrorAction SilentlyContinue)
    foreach ($file in $files) {
        $hash = $null
        try {
            $hash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
        } catch { }

        $items += [pscustomobject]@{
            Name   = $file.Name
            Path   = $file.FullName
            Size   = $file.Length
            Sha256 = $hash
        }
    }
    return $items
}

function Rename-StagedPayload {
    param(
        [pscustomobject]$Sample,
        [object[]]$Files,
        [int]$Total
    )

    if (-not $Files -or $Files.Count -eq 0) { return }

    $payload = $null
    if ($Sample.Sha256) {
        $match = @($Files | Where-Object { $_.Sha256 -eq $Sample.Sha256 })
        if ($match.Count -gt 0) { $payload = $match[0] }
    }
    if (-not $payload) {
        $runnable = @($Files | Where-Object { $_.Name -match '\.(exe|scr|com|pif|bat|cmd|js|jse|vbs|vbe|wsf|hta|msi|lnk)$' })
        if ($runnable.Count -gt 0) { $payload = $runnable[0] }
    }
    if (-not $payload) { $payload = $Files[0] }

    $original = [System.IO.Path]::GetFileName($payload.Name)
    $safe = $original -replace '[<>:"/\\|?*\x00-\x1F]', '_'
    $safe = $safe.Trim()
    if (-not $safe) { $safe = 'sample.bin' }

    $width = ([string]$Total).Length
    if ($width -lt 2) { $width = 2 }
    $prefix = ('{0:D' + $width + '}_') -f $Sample.Id
    $targetName = $prefix + $safe
    $targetPath = Join-Path $Sample.ExtractDir $targetName

    try {
        if ($payload.Path -ne $targetPath) {
            Move-Item -LiteralPath $payload.Path -Destination $targetPath -ErrorAction Stop
        }
        $Sample.StagedFileName = $targetName
        $Sample.OriginalStagedName = $original
    } catch {
        Write-Note ('Rename failed for {0}: {1}' -f $original, $_.Exception.Message) 'Yellow'
        $Sample.StagedFileName = $original
        $Sample.OriginalStagedName = $original
    }
}

function Expand-Sample {
    param(
        [pscustomobject]$Sample,
        [int]$Total = 1
    )

    $folderName = 'sample-{0}-{1}' -f $Sample.Id, $Sample.Source.ToLowerInvariant()
    $extractDir = Join-Path $script:SamplesDir $folderName
    $Sample.ExtractDir = $extractDir
    New-Item -ItemType Directory -Path $extractDir -Force | Out-Null

    $stageStart = Get-Date
    if ($Sample.Source -eq 'Eicar') {
        Write-Note 'Writing EICAR marker. A quarantine here is the expected detection signal.' 'Gray'
        $part1 = 'X5O!P%@AP[4\PZX54(P^)7CC)7}$'
        $part2 = 'EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
        $eicarPath = Join-Path $extractDir 'eicar.com'
        try {
            [System.IO.File]::WriteAllText($eicarPath, ($part1 + $part2), [System.Text.Encoding]::ASCII)
        } catch {
            Write-Note ('Write interrupted (likely an on-access block): {0}' -f $_.Exception.Message) 'Yellow'
        }
    } else {
        Write-Note ('Extracting {0} with {1}' -f (Split-Path -Leaf $Sample.ZipPath), $script:ArchiveTool.Name) 'Gray'
        $result = Expand-WithArchiveTool -Tool $script:ArchiveTool -ZipPath $Sample.ZipPath -Destination $extractDir
        if ($result.ExitCode -gt 1) {
            throw ('{0} failed with exit code {1}: {2}' -f $script:ArchiveTool.Name, $result.ExitCode, (($result.Output | Select-Object -Last 3) -join ' | '))
        }
    }

    $initial = @(Get-SampleFiles -Directory $extractDir)
    if (-not $KeepOriginalNames -and $initial.Count -gt 0) {
        Rename-StagedPayload -Sample $Sample -Files $initial -Total $Total
    }

    $immediate = @(Get-SampleFiles -Directory $extractDir)
    if ($Sample.Source -eq 'Eicar' -and $immediate.Count -gt 0) {
        $Sample.Sha256 = $immediate[0].Sha256
    }

    Start-Sleep -Seconds 2
    $remaining = @(Get-SampleFiles -Directory $extractDir)

    $Sample.StagedFiles = $immediate
    $Sample.RemainingFiles = $remaining.Count

    if ($Sample.Sha256) {
        $hashMatches = @($immediate | Where-Object { $_.Sha256 -eq $Sample.Sha256 })
        $Sample.HashMatch = ($hashMatches.Count -gt 0)
    }

    $Sample.StagingDetections = @(Get-DefenderDetections -Since $stageStart -PathFilter $script:RunDir)
}

function Get-DefenderDetections {
    param(
        [datetime]$Since,
        [string]$PathFilter
    )

    $items = @()

    if (Get-Command Get-MpThreatDetection -ErrorAction SilentlyContinue) {
        try {
            $raw = @(Get-MpThreatDetection -ErrorAction Stop | Where-Object { $_.InitialDetectionTime -ge $Since })
            foreach ($detection in $raw) {
                $paths = @($detection.Resources) -join '; '
                if ($PathFilter -and $paths -and ($paths -notlike ('*' + $PathFilter + '*'))) { continue }

                $items += [pscustomobject]@{
                    Time     = $detection.InitialDetectionTime
                    Threat   = [string]$detection.ThreatName
                    Action   = [string]$detection.ActionSuccess
                    Severity = [string]$detection.SeverityID
                    Paths    = $paths
                    Channel  = 'MpThreatDetection'
                }
            }
            return $items
        } catch { }
    }

    try {
        $filter = @{
            LogName   = 'Microsoft-Windows-Windows Defender/Operational'
            Id        = 1116, 1117
            StartTime = $Since
        }
        $events = @(Get-WinEvent -FilterHashtable $filter -ErrorAction Stop)
    } catch {
        return $items
    }

    foreach ($event in $events) {
        $threat = $null
        $path = $null
        try {
            [xml]$xml = $event.ToXml()
            $fields = @{}
            foreach ($node in @($xml.Event.EventData.Data)) {
                $name = [string]$node.Name
                if ($name) { $fields[$name] = [string]$node.'#text' }
            }
            $threat = $fields['Threat Name']
            if (-not $threat) { $threat = $fields['Threat'] }
            $path = $fields['Path']
        } catch { }

        if (-not $threat) {
            $threat = ($event.Message -split "`r?`n")[0]
        }
        if ($PathFilter -and $path -and ($path -notlike ('*' + $PathFilter + '*'))) { continue }

        $items += [pscustomobject]@{
            Time     = $event.TimeCreated
            Threat   = $threat
            Action   = ''
            Severity = ''
            Paths    = $path
            Channel  = ('EventLog:{0}' -f $event.Id)
        }
    }
    return $items
}
function Invoke-DefenderScan {
    param([string]$FilePath)

    $mpCmdRun = Join-Path $env:ProgramFiles 'Windows Defender\MpCmdRun.exe'
    if (-not (Test-Path -LiteralPath $mpCmdRun)) {
        Write-Note 'MpCmdRun.exe not found; skipping Defender scan.' 'Yellow'
        return $null
    }

    $start = Get-Date
    $output = @(& $mpCmdRun -Scan -ScanType 3 -File $FilePath -DisableRemediation 2>&1)
    $exitCode = $LASTEXITCODE

    $verdict = 'error'
    if ($exitCode -eq 0) { $verdict = 'clean' }
    elseif ($exitCode -eq 2) { $verdict = 'threat' }

    Start-Sleep -Seconds 2
    $detections = @(Get-DefenderDetections -Since $start -PathFilter $script:RunDir)

    return [pscustomobject]@{
        Tool       = 'Defender'
        File       = $FilePath
        Command    = 'MpCmdRun -Scan -ScanType 3 -DisableRemediation'
        ExitCode   = $exitCode
        Verdict    = $verdict
        OutputTail = (($output | Select-Object -Last 3) -join ' | ')
        Detections = $detections
    }
}

function Invoke-CustomScan {
    param([string]$FilePath)

    $resolved = $ScanCommand.Replace('{file}', ('"{0}"' -f $FilePath))
    $start = Get-Date
    $output = @()
    $exitCode = $null

    try {
        $output = @(& cmd.exe /d /c $resolved 2>&1)
        $exitCode = $LASTEXITCODE
    } catch {
        $output = @($_.Exception.Message)
    }

    Start-Sleep -Seconds 2
    $detections = @(Get-DefenderDetections -Since $start -PathFilter $script:RunDir)

    return [pscustomobject]@{
        Tool       = 'custom'
        File       = $FilePath
        Command    = $resolved
        ExitCode   = $exitCode
        Verdict    = 'custom'
        OutputTail = (($output | Select-Object -Last 3) -join ' | ')
        Detections = $detections
    }
}

function Invoke-ScanStage {
    param([pscustomobject]$Sample)

    $files = @(Get-SampleFiles -Directory $Sample.ExtractDir)
    if ($files.Count -eq 0) {
        Write-Note 'No files left to scan.' 'Yellow'
        return
    }

    foreach ($file in $files) {
        if ($ScanWithDefender) {
            $result = Invoke-DefenderScan -FilePath $file.Path
            if ($result) { $Sample.Scan += $result }
        }
        if (-not [string]::IsNullOrWhiteSpace($ScanCommand)) {
            $Sample.Scan += Invoke-CustomScan -FilePath $file.Path
        }
    }
}

function Select-PrimaryFile {
    param(
        [pscustomobject]$Sample,
        [object[]]$Files
    )

    $runnable = @($Files | Where-Object { $_.Name -match '\.(exe|scr|com|pif|bat|cmd|js|jse|vbs|vbe|wsf|hta|msi|lnk)$' })
    if ($runnable.Count -eq 0) { return $null }

    $match = @($runnable | Where-Object { $Sample.Sha256 -and $_.Sha256 -eq $Sample.Sha256 })
    if ($match.Count -gt 0) { return $match[0] }
    return $runnable[0]
}

function Invoke-SampleExecution {
    param([pscustomobject]$Sample)

    if ($Sample.Source -eq 'Eicar') {
        Write-Note 'EICAR is a detection marker, not a payload; skipping execution.' 'Yellow'
        $Sample.ExecutionSkipReason = 'EICAR test file'
        return
    }

    $files = @(Get-SampleFiles -Directory $Sample.ExtractDir)
    if ($files.Count -eq 0) {
        Write-Note 'Nothing to execute; all files were removed during staging.' 'Yellow'
        $Sample.ExecutionSkipReason = 'no files survived staging'
        return
    }

    $target = Select-PrimaryFile -Sample $Sample -Files $files
    if (-not $target) {
        Write-Note 'No auto-runnable file type found; skipping execution.' 'Yellow'
        $Sample.ExecutionSkipReason = 'no auto-runnable file type'
        return
    }

    Write-Note ('Target: {0}' -f $target.Path) 'Gray'
    $start = Get-Date
    $process = $null
    $processId = $null
    $exited = $false
    $exitCode = $null
    $errorText = $null

    try {
        $process = Start-Process -FilePath $target.Path -WorkingDirectory $Sample.ExtractDir -PassThru -ErrorAction Stop
        $processId = $process.Id
        $exited = $process.WaitForExit($RunTimeoutSeconds * 1000)
        if ($exited) {
            try { $exitCode = $process.ExitCode } catch { }
        } else {
            Write-Note ('Timeout after {0}s; killing process tree {1}.' -f $RunTimeoutSeconds, $processId) 'Yellow'
            & "$env:SystemRoot\System32\taskkill.exe" /PID $processId /T /F 2>&1 | Out-Null
        }
    } catch {
        $errorText = $_.Exception.Message
        Write-Note ('Launch failed: {0}' -f $errorText) 'Red'
    }

    Start-Sleep -Seconds 3
    $detections = @(Get-DefenderDetections -Since $start -PathFilter $script:RunDir)

    $Sample.Execution = [pscustomobject]@{
        File       = $target.Path
        Pid        = $processId
        StartedAt  = $start
        Exited     = $exited
        ExitCode   = $exitCode
        TimedOut   = ((-not $exited) -and (-not $errorText))
        Error      = $errorText
        Detections = $detections
    }
}

function Write-RunReport {
    param(
        [object[]]$Samples,
        [datetime]$StartedAt
    )

    if (-not $script:ReportsDir -or -not (Test-Path -LiteralPath $script:ReportsDir)) { return }

    $summary = @()
    foreach ($sample in @($Samples)) {
        $scanVerdicts = @()
        $scanDetections = 0
        $threats = @()

        foreach ($result in @($sample.Scan)) {
            $scanVerdicts += ('{0}={1}' -f $result.Tool, $result.Verdict)
            foreach ($detection in @($result.Detections)) {
                $scanDetections++
                if ($detection.Threat) { $threats += $detection.Threat }
            }
        }

        $stagingDetections = @($sample.StagingDetections).Count
        foreach ($detection in @($sample.StagingDetections)) {
            if ($detection.Threat) { $threats += $detection.Threat }
        }

        $execution = 'no'
        $execDetections = 0
        if ($sample.ExecutionSkipReason) { $execution = 'skipped' }
        if ($sample.Execution) {
            $execDetections = @($sample.Execution.Detections).Count
            if ($sample.Execution.TimedOut) { $execution = 'timeout-killed' }
            elseif ($sample.Execution.Error) { $execution = 'launch-error' }
            elseif ($sample.Execution.Exited) { $execution = 'exited' }
            else { $execution = 'started' }
            foreach ($detection in @($sample.Execution.Detections)) {
                if ($detection.Threat) { $threats += $detection.Threat }
            }
        }

        $summary += [pscustomobject]@{
            Id           = $sample.Id
            Source       = $sample.Source
            Family       = $sample.Signature
            FileType     = $sample.FileType
            StagedFile   = $(if ($sample.StagedFileName) { $sample.StagedFileName } else { $sample.FileName })
            Sha256       = $sample.Sha256
            Archive      = $(if ($sample.ZipPath) { Split-Path -Leaf $sample.ZipPath } else { '' })
            Staged       = @($sample.StagedFiles).Count
            Remaining    = $sample.RemainingFiles
            HashMatch    = $sample.HashMatch
            Scan         = ($scanVerdicts -join '; ')
            Execution    = $execution
            Detections   = ($stagingDetections + $scanDetections + $execDetections)
            Threats      = (($threats | Where-Object { $_ } | Select-Object -Unique) -join '; ')
            StagingError = $sample.StagingError
        }
    }

    Write-Stage 'Run summary'
    if ($summary.Count -gt 0) {
        if ($DownloadOnly) {
            $summary | Format-Table -Property Id, Source, Family, FileType, Sha256, Archive -AutoSize | Out-String | Write-Host
        } else {
            $summary | Format-Table -Property Id, Source, Family, FileType, StagedFile, Staged, Remaining, HashMatch, Scan, Execution, Detections -AutoSize | Out-String | Write-Host
        }
        $csvPath = Join-Path $script:ReportsDir 'summary.csv'
        $summary | Export-Csv -LiteralPath $csvPath -NoTypeInformation -Encoding UTF8
        Write-Note ('Summary: {0}' -f $csvPath) 'Gray'
    } else {
        Write-Note 'No samples were processed.' 'Yellow'
    }

    $report = [pscustomobject]@{
        RunId            = (Split-Path -Leaf $script:RunDir)
        StartedAt        = $StartedAt
        CompletedAt      = Get-Date
        Host             = $env:COMPUTERNAME
        User             = ('{0}\{1}' -f $env:USERDOMAIN, $env:USERNAME)
        Provider         = $Provider
        Query            = $Query
        QueryValue       = $QueryValue
        DownloadOnly     = $DownloadOnly.IsPresent
        ExecutionEnabled = $Execute.IsPresent
        Samples          = @($Samples)
    }
    $jsonPath = Join-Path $script:ReportsDir 'run.json'
    $report | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $jsonPath -Encoding UTF8
    Write-Note ('Details: {0}' -f $jsonPath) 'Gray'
}

function Remove-RunSamples {
    if ($DownloadOnly) {
        Write-Note ('Downloaded ZIP archives kept at {0}' -f $script:ZipsDir) 'Yellow'
        return
    }
    if ($KeepSamples) {
        Write-Note ('Samples kept at {0}' -f $script:SamplesDir) 'Yellow'
        return
    }

    foreach ($directory in @($script:SamplesDir, $script:ZipsDir)) {
        if ($directory -and (Test-Path -LiteralPath $directory)) {
            try {
                Remove-Item -LiteralPath $directory -Recurse -Force -ErrorAction Stop
            } catch {
                Write-Note ('Cleanup failed for {0}: {1}' -f $directory, $_.Exception.Message) 'Yellow'
            }
        }
    }
    Write-Note 'Staged samples and archives removed. Reports retained.' 'Gray'
}
$script:Failed = $false
$script:RunDir = $null
$script:ZipsDir = $null
$script:SamplesDir = $null
$script:ReportsDir = $null
$script:ArchiveTool = $null
$script:TranscriptStarted = $false
$script:MbApi = 'https://mb-api.abuse.ch/api/v1/'
$script:AuthKey = ([string]$AuthKey).Trim()
$ProgressPreference = 'SilentlyContinue'

$runStartedAt = Get-Date
$samples = @()

if (-not $IsWindows -and $PSVersionTable.PSVersion.Major -ge 6) {
    throw 'This harness targets Windows.'
}
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch { }

Write-Host ''
Write-Host '  AV sample test harness - foundation' -ForegroundColor White
Write-Host '  Defensive testing only. Execution requires an isolated, snapshotted VM.' -ForegroundColor DarkGray

try {
    $runDir = New-RunLayout
    Write-Note ('Run directory: {0}' -f $runDir) 'Gray'

    try {
        Start-Transcript -Path (Join-Path $runDir 'harness.log') -Append | Out-Null
        $script:TranscriptStarted = $true
    } catch {
        Write-Note ('Transcript not started: {0}' -f $_.Exception.Message) 'Yellow'
    }

    if ($DownloadOnly -and $Provider -ne 'MalwareBazaar') {
        throw '-DownloadOnly requires -Provider MalwareBazaar.'
    }
    if ($DownloadOnly -and ($Execute -or $ScanWithDefender -or (-not [string]::IsNullOrWhiteSpace($ScanCommand)))) {
        throw '-DownloadOnly cannot be combined with -Execute, -ScanWithDefender, or -ScanCommand.'
    }
    if ($Execute) {
        Assert-ExecutionGates
    } elseif ($DownloadOnly) {
        Write-Note 'Download-only mode: extraction, staging, scanning and execution disabled.' 'Green'
    } else {
        Write-Note 'Execution disabled (default). Acquisition, staging and scanning only.' 'Green'
    }

    if ($Provider -eq 'MalwareBazaar' -and [string]::IsNullOrWhiteSpace($AuthKey)) {
        throw 'MalwareBazaar requires an Auth-Key. Get one free at https://auth.abuse.ch/ and set $env:MB_AUTH_KEY.'
    }
    if ($ScanCommand -and (-not $ScanCommand.Contains('{file}'))) {
        throw '-ScanCommand must contain the {file} placeholder.'
    }

    if (-not $DownloadOnly) {
        $script:ArchiveTool = Get-ArchiveTool
        Write-Note ('Archive tool: {0} ({1})' -f $script:ArchiveTool.Name, $script:ArchiveTool.Path) 'Gray'
    }

    Write-Stage 'Acquiring samples'
    if ($HashFile) {
        if ($Provider -ne 'MalwareBazaar') {
            throw '-HashFile requires -Provider MalwareBazaar.'
        }
        $samples = @(Get-MalwareBazaarHashSamples)
    } elseif ($Provider -eq 'Eicar') {
        $samples = @(Get-EicarSample)
        Write-Note 'EICAR sample queued (no download needed).' 'Green'
    } else {
        $samples = @(Get-MalwareBazaarSamples)
    }

    if ($DownloadOnly) {
        Write-Note ('Download-only complete: ZIP archives are in {0}' -f $script:ZipsDir) 'Green'
    } else {
        Write-Stage 'Staging samples'
        foreach ($sample in $samples) {
            try {
                Expand-Sample -Sample $sample -Total $samples.Count
                $stagedCount = @($sample.StagedFiles).Count
                if ($sample.StagedFileName) {
                    Write-Note ('Staged as {0}' -f $sample.StagedFileName) 'Gray'
                }
                Write-Note ('Staged {0} file(s); {1} present after 2s.' -f $stagedCount, $sample.RemainingFiles)
            } catch {
                $sample.StagingError = $_.Exception.Message
                Write-Note ('Staging failed: {0}' -f $_.Exception.Message) 'Red'
            }

            if (@($sample.StagingDetections).Count -gt 0) {
                $names = @($sample.StagingDetections | ForEach-Object { $_.Threat } | Where-Object { $_ } | Select-Object -Unique)
                Write-Note ('Detection signal during staging: {0}' -f ($names -join ', ')) 'Green'
            }
        }

        if ($ScanWithDefender -or (-not [string]::IsNullOrWhiteSpace($ScanCommand))) {
            Write-Stage 'Scanning staged samples'
            foreach ($sample in $samples) {
                try {
                    Invoke-ScanStage -Sample $sample
                } catch {
                    Write-Note ('Scan failed: {0}' -f $_.Exception.Message) 'Red'
                }
            }
        }

        if ($Execute) {
            Write-Stage 'Executing samples'
            foreach ($sample in $samples) {
                try {
                    Invoke-SampleExecution -Sample $sample
                } catch {
                    Write-Note ('Execution failed: {0}' -f $_.Exception.Message) 'Red'
                }
            }
        }
    }
} catch {
    $script:Failed = $true
    Write-Host ''
    Write-Host ('ERROR: {0}' -f $_.Exception.Message) -ForegroundColor Red
    if ($_.InvocationInfo) {
        Write-Note ('At: {0}' -f $_.InvocationInfo.PositionMessage.Trim()) 'DarkGray'
    }
} finally {
    if ($script:ReportsDir) {
        try {
            Write-RunReport -Samples $samples -StartedAt $runStartedAt
        } catch {
            Write-Note ('Could not write report: {0}' -f $_.Exception.Message) 'Red'
        }
        Remove-RunSamples
    }
    if ($script:TranscriptStarted) {
        try { Stop-Transcript | Out-Null } catch { }
    }
}

if ($script:Failed) { exit 1 }
