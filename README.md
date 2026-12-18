# AV Sample Test Harness

A PowerShell harness for **defensive** testing of an antivirus endpoint engine
against real malware samples from [MalwareBazaar](https://bazaar.abuse.ch/) plus
a safe EICAR control.

> **Warning:** this tool downloads and can execute live malware. Use it only on
> systems and samples you are authorized to test, and only inside a disposable,
> snapshotted virtual machine with egress blocked during detonation. Never run
> it on a production workstation.

## What it does

1. Queries MalwareBazaar by tag, signature, file type, or SHA256 (or reads a hash list).
2. Downloads the password-protected ZIPs directly from the API.
3. Extracts them with 7-Zip or WinRAR (`infected` password).
4. Verifies the staged file hash against the expected SHA256.
5. Numbers the primary payload (`001_original.msi`, `002_...`).
6. Optionally scans with Microsoft Defender or your own scanner command.
7. Optionally executes the payload with a hard timeout and process-tree kill.
8. Writes CSV/JSON reports and removes staged samples unless `-KeepSamples`.

## Browser-extension testing

The `browser-extension-test` folder contains a separate harness that measures
whether a Chrome/Edge/Brave extension blocks MalwareBazaar downloads. It opens each
sample page in a real browser, clicks the download link, and records blocked vs.
successful downloads:

```powershell
cd .\browser-extension-test
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
Unblock-File .\Start-TestBrowser.ps1
Unblock-File .\Test-ExtensionDownloads.ps1
.\Start-TestBrowser.ps1 -Browser Chrome
```

Install the extension in that dedicated browser profile, log in, and solve the
hCaptcha. Then, in a second PowerShell window, run:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
.\Test-ExtensionDownloads.ps1 -HashDir "$env:USERPROFILE\Desktop\zips" -Limit 5
```

Node.js LTS is required. If the test says “Node.js is required” or `node -v` is
not recognized, install it with
`winget install --id OpenJS.NodeJS.LTS -e --source winget --accept-source-agreements --accept-package-agreements`
(or the LTS `.msi` from <https://nodejs.org/en/download>), then close and reopen
PowerShell before retrying. See
[Node.js troubleshooting](browser-extension-test/README.md#nodejs-is-required-or-node-is-not-recognized).

If you downloaded the repository as a ZIP and need a later fix, see
[Updating an extracted ZIP](browser-extension-test/README.md#updating-an-extracted-zip)
to refresh `extension-download-test.js` without re-downloading everything.

See [browser-extension-test/README.md](browser-extension-test/README.md) for
setup, output, and limitations.

## Requirements

- Windows 10/11 with PowerShell 5.1+
- A free abuse.ch Auth-Key from <https://auth.abuse.ch/>
- 7-Zip **or** WinRAR for the default extraction pipeline (not required with `-DownloadOnly`; 7-Zip is preferred when both are installed)

## Quick start

Run the safe EICAR control first:

```powershell
.\Invoke-AvSampleTest.ps1 -Provider Eicar -ScanWithDefender
```

Set the API key for the current session only. `-AsSecureString` keeps the pasted key from being echoed on screen:

```powershell
$secureKey = Read-Host 'Paste abuse.ch Auth-Key' -AsSecureString
$env:MB_AUTH_KEY = (New-Object System.Net.NetworkCredential('', $secureKey)).Password
```

Download and stage a small batch:

```powershell
.\Invoke-AvSampleTest.ps1 -Provider MalwareBazaar -Query tag -QueryValue msi `
    -Skip 500 -Limit 500 -KeepSamples
```

To download only EXE files (by file type, not tag), start with a small pilot batch:

```powershell
.\Invoke-AvSampleTest.ps1 -Provider MalwareBazaar `
    -Query filetype -QueryValue exe `
    -Limit 5 -KeepSamples
```

To download the password-protected ZIP archives **without extracting, staging,
scanning, or running them**, add `-DownloadOnly`. This skips the 7-Zip/WinRAR
requirement and keeps the archives in the run's `zips\` folder:

```powershell
.\Invoke-AvSampleTest.ps1 -Provider MalwareBazaar `
    -Query filetype -QueryValue exe `
    -Limit 15 -DownloadOnly
```

`-DownloadOnly` cannot be combined with `-Execute`, `-ScanWithDefender`, or
`-ScanCommand`, and does not require `-KeepSamples`.

Add `-ScanWithDefender` to scan each staged file, or `-ScanCommand` to invoke
your own scanner CLI:

```powershell
.\Invoke-AvSampleTest.ps1 -Provider MalwareBazaar -Query tag -QueryValue msi `
    -Skip 500 -Limit 500 -ScanCommand 'C:\av\avcli.exe scan --path {file}' -KeepSamples
```

Execution is double-gated and should only be used inside a snapshotted VM:

```powershell
.\Invoke-AvSampleTest.ps1 -Provider MalwareBazaar -Query hash `
    -QueryValue <sha256> -Execute -ConfirmIsolatedVm
```

## Update

To refresh `Invoke-AvSampleTest.ps1` in an extracted ZIP copy:

```powershell
cd C:\Users\win10\Downloads\av-test-mb-main
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
Invoke-WebRequest -Uri "https://raw.githubusercontent.com/guardian-kn1ght/av-test-mb/main/Invoke-AvSampleTest.ps1" -OutFile ".\Invoke-AvSampleTest.ps1"
Unblock-File .\Invoke-AvSampleTest.ps1
```

## Pagination

The MalwareBazaar API has no page/offset parameter. For `tag` and `signature`
queries it returns the newest results first (maximum 1,000), so the website's
pages are reproduced with `-Skip`:

```powershell
# Site pages are 250 entries each: pages 3-4 = entries 501-1000
.\Invoke-AvSampleTest.ps1 -Provider MalwareBazaar -Query tag -QueryValue msi `
    -Skip 500 -Limit 500 -KeepSamples
```

For `-Query filetype`, the community API currently returns only about 100 rows
even when a larger `limit` is requested, even though the docs advertise up to
1,000. Because there is no offset parameter, `-Skip` alone cannot reach older
results; `-Skip 100` against a 100-row response leaves nothing.

When the API returns fewer rows than `-Skip + -Limit`, the harness automatically
fetches MalwareBazaar's official recent 48-hour export
(`/v2/files/exports/<Auth-Key>/recent.json`), filters it by `file_type`, then
merges and de-duplicates by SHA256 with the API results.

The 48-hour export can contain fewer than 500 EXE records (roughly 190 observed).
If the combined list is still shorter than requested for an `exe` filetype query,
the harness queries a list of common Windows malware signatures through
`get_siginfo`, keeps only records whose `file_type` is `exe`, de-duplicates them
by SHA256, and appends them until the pool reaches `-Skip + -Limit`. Signature
entries are grouped by family rather than globally time-sorted. `-Skip` and
`-Limit` then apply to the combined list.

To get 500 EXE-filetype samples without extracting:

```powershell
.\Invoke-AvSampleTest.ps1 -Provider MalwareBazaar -Query filetype -QueryValue exe `
    -Limit 500 -DownloadOnly
```

If the newest 100 hashes have already hit the twice-per-day download limit,
skip them and take the next 500 from the combined list:

```powershell
.\Invoke-AvSampleTest.ps1 -Provider MalwareBazaar -Query filetype -QueryValue exe `
    -Skip 100 -Limit 500 -DownloadOnly
```

If the latest API/export rows have already been attempted and you want the
signature-supplemented pool, skip past the ~200 API/export entries:

```powershell
.\Invoke-AvSampleTest.ps1 -Provider MalwareBazaar -Query filetype -QueryValue exe `
    -Skip 200 -Limit 500 -DownloadOnly
```

If the recent export is temporarily unavailable, the harness continues with the
API rows it already received, then uses the EXE signature supplement if needed.

For exact leftovers, put one SHA256 per line in a file:

```powershell
.\Invoke-AvSampleTest.ps1 -Provider MalwareBazaar -HashFile .\msi-leftovers.txt -Limit 100
```

## Naming

The primary payload in each sample directory is renamed with a zero-padded
sample number:

```
av-harness\<run-id>\samples\sample-1-malwarebazaar\001_setup.msi
av-harness\<run-id>\samples\sample-2-malwarebazaar\002_invoice.msi
```

Only the file matching the expected SHA256 (or the first runnable file) is
renamed; sidecar files keep their original names. Use `-KeepOriginalNames` to
disable numbering. Downloaded ZIPs keep their SHA256 name for integrity.

## Reports

Reports are written to `%USERPROFILE%\av-harness\<run-id>\reports\`:

- `summary.csv` - one row per sample, including the staged filename
- `run.json` - full details, hashes, scan results, detections, execution result

A transcript is kept at `<run-id>\harness.log`.

## API key handling

The key is read from `$env:MB_AUTH_KEY` (or `-AuthKey`). API queries send it in
the `Auth-Key` HTTP header. When the recent-export fallback is used for
`-Query filetype`, the key is placed in the official export URL path; the harness
never prints that URL, and export errors are sanitized so the key is not echoed.
It is never written to reports or console output and must never be committed to
this repository or pasted into shared transcripts.

If a key is ever exposed, revoke and regenerate it at
<https://auth.abuse.ch/>.

To replace a key, clear the old value from the current session first, then paste
the new key at the prompt:

```powershell
Remove-Item Env:MB_AUTH_KEY -ErrorAction SilentlyContinue
$secureKey = Read-Host 'Paste the NEW abuse.ch Auth-Key' -AsSecureString
$env:MB_AUTH_KEY = (New-Object System.Net.NetworkCredential('', $secureKey)).Password
```

## Extending for your AV

- Replace `Get-DefenderDetections` with your product's log/telemetry parser.
- Use `-ScanCommand` to call your scanner CLI.
- Extend `Invoke-SampleExecution` for process-tree, registry, and file-system
  monitoring.
- Extend `Select-PrimaryFile` if you need document or installer-specific logic.

## Troubleshooting

### "running scripts is disabled on this system"

Windows blocks downloaded, unsigned scripts by default. Allow it for the current
PowerShell window only:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
Unblock-File .\Invoke-AvSampleTest.ps1
```

Do not change the machine-wide policy just for this harness.

### "MalwareBazaar requires an Auth-Key"

`Read-Host -AsSecureString` prompts and waits without echoing the key. Paste the
key **at the prompt** and press Enter; text placed after `Read-Host` in quotes is
only the prompt message. Check without printing the key:

```powershell
if ([string]::IsNullOrWhiteSpace($env:MB_AUTH_KEY)) { 'KEY MISSING' } else { 'KEY SET' }
```

### "401 Unauthorized" or `unknown_auth_key`

The API did not recognize the key. It may have been revoked, regenerated, or
copied with extra whitespace. Create a new key at <https://auth.abuse.ch/> and
test it directly:

```powershell
curl.exe -s -X POST https://mb-api.abuse.ch/api/v1/ `
  -H "Auth-Key: $env:MB_AUTH_KEY" `
  -d "query=get_taginfo&tag=msi&limit=1"
```

A valid key returns `"query_status": "ok"`. `unknown_auth_key` means the key is
not active and must be replaced.

### Downloads fail with 403 and a Helxis / endpoint-protection block page

If the output contains a block page such as:

```text
Download failed for ...: The remote server returned an error: (403) Forbidden. | Helxis Endpoint Protection
DANGEROUS CONTENT BLOCKED
Threat: win.Stealer.Warden
```

then the query worked, but endpoint protection on the Windows VM intercepted the
sample download and returned its own HTTP 403 response. This is not a
MalwareBazaar or Auth-Key failure.

For sample acquisition in the isolated test VM, either:

- Allow/exclude `https://mb-api.abuse.ch/api/v1/`, PowerShell
  (`powershell.exe` / `pwsh.exe`), and `%USERPROFILE%\av-harness` in the endpoint
  product, or temporarily pause its web/real-time protection while downloading.
  Restore protection before scanning or testing.
- Or acquire the password-protected ZIPs in a clean download VM without the
  endpoint product and transfer them into the isolated test VM.

Then rerun the small pilot with `-KeepSamples`. These 403s are local blocks and
are separate from the browser-extension download test.

### `MalwareBazaar query failed: error` when using `-Query tag -QueryValue exe`

MalwareBazaar can reject the literal tag `exe` with a generic `error`. Use the
file-type query instead:

```powershell
.\Invoke-AvSampleTest.ps1 -Provider MalwareBazaar -Query filetype -QueryValue exe `
    -Limit 5 -KeepSamples
```

To test the file-type query directly without printing the key:

```powershell
curl.exe -s -X POST https://mb-api.abuse.ch/api/v1/ `
  -H "Auth-Key: $env:MB_AUTH_KEY" `
  -d "query=get_file_type&file_type=exe&limit=1"
```

### "429 Too Many Requests" or "already been downloaded 2 times today"

MalwareBazaar limits each sample to two downloads per Auth-Key per day. Every
`get_file` request counts against that limit even if local endpoint protection
blocks the response or the harness cannot use the ZIP, so re-running the same
newest list keeps failing with 429 for those hashes. Use different/older hashes
(for example `-Skip` with the filetype recent-export fallback, or `-HashFile`),
or wait for the daily limit to reset. There is also an IP-wide daily download
limit of about 2,000 requests per day.

### "502 Bad Gateway"

The community API is known to return 502 for `get_taginfo` / `get_siginfo` /
`get_file_type` requests with `limit=1000`. The harness requests `Skip + Limit` entries, so
`-Skip 500 -Limit 500` triggers it. The API has no offset parameter; run the
newest batch instead:

```powershell
.\Invoke-AvSampleTest.ps1 -Provider MalwareBazaar -Query tag -QueryValue msi `
    -Limit 500 -KeepSamples
```

For an older set, collect the SHA256 values and pass them with `-HashFile`. If
even a small query returns 502, wait and retry; the service may be temporarily
unavailable.

### Extraction hangs at "Extracting ... with WinRAR"

If you only need the downloaded ZIPs, rerun with `-DownloadOnly` to skip
extraction entirely. Otherwise, WinRAR is a GUI program and can wait on a
hidden dialog for a damaged archive or an unexpected password. Stop the run,
kill WinRAR, install 7-Zip, and retry.
The harness detects 7-Zip automatically and prefers it:

```powershell
Get-Process WinRAR -ErrorAction SilentlyContinue | Stop-Process -Force
winget install --id 7zip.7zip -e
```

The updated harness also kills a stalled WinRAR after 180 seconds and records a
staging error instead of hanging forever.

### Some downloads return 403 without a local block page

When the response is not from local endpoint protection, the harness skips
samples that the download API refuses and continues. Check the error text
printed by the updated script:

- `unknown_auth_key` - the Auth-Key is no longer valid.
- `file_not_found` - the sample is no longer downloadable.
- A rate/quota message (`429`) - wait before retrying, or choose other hashes.
  Each sample can be downloaded twice per Auth-Key per day, and the IP-wide
  limit is about 2,000 downloads per day. Requests blocked locally still count.

For a first run, use a small batch such as `-Limit 5` to confirm extraction and
scanning before downloading hundreds of samples.

## Limitations

- No network simulation, persistence checks, or multi-process behavioural
  monitoring yet.
- MSI payloads are launched through the shell association; `msiexec` may detach
  before the timeout is applied.
- Samples that depend on their own filename may behave differently after
  numbering.
- Staged files are deleted after each run unless `-KeepSamples` is used.

## Authorized use

MalwareBazaar is a service for defenders and researchers. Only download and
execute samples you are legally authorized to handle, and follow abuse.ch's
fair-use terms. The authors are not responsible for misuse or damage.
