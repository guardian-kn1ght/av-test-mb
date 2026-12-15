# Browser-Extension Download Test

Measure how often a browser extension blocks real MalwareBazaar samples when the
site's **download** link is clicked. The tool opens each sample page in a real
Chrome/Edge/Brave window with the extension enabled, clicks the download link, and
checks whether the file was allowed to land in an output folder.

> **Warning:** this downloads live malware. Use a disposable, snapshotted
> Windows VM only. Do not run it on a production workstation, and do not open
> successful downloads outside the VM.

## Start here: allow the scripts for this PowerShell window

Windows blocks downloaded `.ps1` files by default. Run these commands in the
PowerShell window **before** starting the browser or the test:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
Unblock-File .\Start-TestBrowser.ps1
Unblock-File .\Test-ExtensionDownloads.ps1
```

The setting applies only to that PowerShell window. If you open a second
window for the test, run the commands there too. Verify with:

```powershell
Get-ExecutionPolicy -Scope Process
```

It should print `Bypass`.

If the policy is controlled by Group Policy and `Set-ExecutionPolicy` is
rejected, launch each script in a child PowerShell process instead:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Start-TestBrowser.ps1 -Browser Chrome
```

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Test-ExtensionDownloads.ps1 -HashDir "$env:USERPROFILE\Desktop\zips" -Limit 5
```

## What it does

- Reads SHA256 hashes from filenames such as
  `C:\Users\win10\Desktop\zips\3c3fec...` (the folder in the screenshot).
- Opens `https://bazaar.abuse.ch/sample/<hash>/` in the test browser.
- Clicks the site's **download sample** link, then clicks the final
  **Download** button on the intermediate `/download/<hash>/` page.
- Watches the browser's download events and the output folder.
- Records one of three outcomes:
  - `downloaded` - the file completed and stayed in the output folder.
  - `blocked` - the download was canceled, never started, or the file
    disappeared after completion.
  - `error` - hCaptcha/login was not completed, the page had no download link,
    or another non-extension error occurred.
- Saves successful files as `<hash>.zip` and writes a CSV/JSON report.

The extension is **not** disabled, bypassed, or inspected. It runs normally in
the test browser.

## Requirements

- Windows 10/11
- Chrome, Edge, or Brave
- Node.js LTS
- The extension under test, installed in a dedicated browser profile
- A MalwareBazaar account if the site asks you to log in

Install Node.js once:

```powershell
winget install --id OpenJS.NodeJS.LTS -e --source winget --accept-source-agreements --accept-package-agreements
```

`--source winget` avoids a common `msstore` certificate error
(`0x8A15005E`). If `winget` is unavailable or still fails, install the Node.js
LTS **Windows Installer (.msi)** from <https://nodejs.org/en/download> with the
default options.

Close and reopen PowerShell after installation. `node` and `npm` are only added
to `PATH` for new processes, so the window that was already open will still say
they are not recognized. Verify in the new window:

```powershell
node -v
npm -v
```

## Updating an extracted ZIP

If you downloaded the repository as a ZIP, it does not update itself. To refresh
the test script without re-downloading everything, run this in the
`browser-extension-test` folder:

```powershell
Invoke-WebRequest -Uri "https://raw.githubusercontent.com/guardian-kn1ght/av-test-mb/main/browser-extension-test/extension-download-test.js" -OutFile ".\extension-download-test.js"
Unblock-File .\extension-download-test.js
```

This is useful when a fix changes only `extension-download-test.js`. After
updating, rerun the pilot; current versions print both `clicked:` lines before
the download outcome.

## One-time browser setup

Start a browser with its own profile and a local DevTools port:

```powershell
cd .\browser-extension-test
.\Start-TestBrowser.ps1 -Browser Chrome
```

Use `-Browser Edge` or `-Browser Brave` if the extension is installed there.

In the browser window that opens:

1. Install or enable the extension under test **in this profile**. This is a
   separate profile from your normal browsing profile.
2. Log in to MalwareBazaar if needed.
3. Complete the hCaptcha checkbox once.
4. Leave the browser open.

The browser is listening on `http://127.0.0.1:9222` for the test script. This
profile is persistent, so you only need to install the extension and complete
the hCaptcha once.

> Do not use your everyday browser profile for this. Current Chrome versions
> restrict remote debugging on the default profile, and the test should not mix
> live samples with normal browsing.

## Run the test

Open a **second** PowerShell window, go to the harness folder, and apply the
same policy commands from
[Start here](#start-here-allow-the-scripts-for-this-powershell-window). Adjust
the path if you cloned the repo instead of downloading the ZIP:

```powershell
cd "$env:USERPROFILE\Downloads\av-test-mb-main\browser-extension-test"

Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
Unblock-File .\Test-ExtensionDownloads.ps1
```

Pilot with five samples first:

```powershell
.\Test-ExtensionDownloads.ps1 -HashDir "$env:USERPROFILE\Desktop\zips" -Limit 5
```

After the pilot works, run the full set:

```powershell
.\Test-ExtensionDownloads.ps1 -HashDir "$env:USERPROFILE\Desktop\zips"
```

If the extension blocks the sample page before the download link appears, or if
you want to test the direct download endpoint, use:

```powershell
.\Test-ExtensionDownloads.ps1 -HashDir "$env:USERPROFILE\Desktop\zips" -Mode direct
```

`direct` opens `https://bazaar.abuse.ch/download/<hash>/` instead of the sample
information page, then clicks the **Download** button on that confirmation page.
The browser extension still inspects the download; this mode just skips the
sample page.

## Output

Each run creates a timestamped folder:

```text
C:\Users\win10\av-test-output\run-2026-12-15_09-45-00\
  downloads\              successfully downloaded files, named <hash>.zip
  reports\results.csv     one row per hash
  reports\summary.json    counts and full details
  blocked-pages\          screenshots/HTML for blocked/error pages
```

The console summary looks like:

```text
=== SUMMARY ===
Tested:     61/61
Downloaded: 12
Blocked:    47
Errors:     2
```

`Blocked` is the number the extension appears to have caught. `Errors` are
separate because a captcha/login/page failure is not proof that the extension
blocked anything.

The harness redirects downloads to the run's `downloads\` folder, so successful
samples do **not** appear in the browser's normal Downloads folder. It receives
each file under Chrome's GUID name, waits for it to finish, and renames it to
`<hash>.zip`. Chrome's download history can then show the original GUID entry as
**Removed** because the old path no longer exists. That label is usually the
harness's rename, not an extension block. A real block is recorded as `BLOCKED`
in the console and `reports\results.csv`.

MalwareBazaar serves samples as ZIPs encrypted with the password `infected`.
Some extensions do not unpack or scan encrypted ZIPs, so they allow the file even
when the payload inside is malicious. `DOWNLOADED` means the ZIP survived; it
does not mean the content is clean. Keep the ZIPs in the isolated VM.

### Get a baseline first

Chrome Safe Browsing (or Edge SmartScreen) can also cancel a download. To avoid
crediting the extension for a browser-level block, run a small batch with the
extension **disabled** in the same test profile, then enable it and repeat:

```powershell
# 1. Disable the extension in chrome://extensions or edge://extensions.
.\Test-ExtensionDownloads.ps1 -HashDir "$env:USERPROFILE\Desktop\zips" -Limit 10 -OutDir "$env:USERPROFILE\av-test-output-baseline"

# 2. Re-enable the extension and run the same 10 hashes into a separate folder.
.\Test-ExtensionDownloads.ps1 -HashDir "$env:USERPROFILE\Desktop\zips" -Limit 10 -OutDir "$env:USERPROFILE\av-test-output-with-extension"
```

Downloads blocked in the second run but successful in the baseline are the
strongest evidence that the extension itself caught them. Treat single-run
counts as a browser-stack result, not guaranteed extension telemetry.

## Options

| Option | Meaning |
| --- | --- |
| `-HashDir` | Folder whose filenames contain SHA256 hashes. Default: `%USERPROFILE%\Desktop\zips` |
| `-HashFile` | Optional text file with one SHA256 per line |
| `-OutDir` | Output root. Default: `%USERPROFILE%\av-test-output` |
| `-Port` | DevTools port. Default: `9222` |
| `-TimeoutSeconds` | Per-download wait. Default: `120` |
| `-StartTimeoutSeconds` | Max wait for a download to begin. Default: `30` |
| `-SettleSeconds` | Extra wait before checking whether the extension removed the file. Default: `5` |
| `-DelaySeconds` | Delay between samples. Default: `3` |
| `-Limit` | Test only the first N hashes |
| `-Mode page\|direct` | Sample page, or direct `/download/` confirmation page |
| `-NoScreenshots` | Skip screenshots/HTML for failures |

For larger files, increase `-TimeoutSeconds`. A 155 MB sample can take longer
than 120 seconds to arrive.

## What counts as "blocked"

A browser extension can cancel a download in several ways. The harness counts
these as blocked:

- Chromium reports the download as canceled.
- The download link is clicked but no download starts.
- The download completes, but the file is removed or quarantined within the
  settle window.

Without extension-specific telemetry, "no file appeared" is not a perfect
attribution: the site or the network can also fail. The CSV records the reason
and the failure screenshots so you can verify ambiguous cases. If the extension
has its own log or notification page, compare those entries with the CSV.

## Troubleshooting

### "Node.js is required" or `node` is not recognized

The wrapper needs both `node` and `npm`. The browser may already be running
correctly; the script exits before it connects, so the browser is not the
problem.

1. Install Node.js LTS:

   ```powershell
   winget install --id OpenJS.NodeJS.LTS -e --source winget --accept-source-agreements --accept-package-agreements
   ```

   If `winget` reports a certificate error for the `msstore` source
   (`0x8A15005E`), the `--source winget` above avoids it.

2. If `winget` is unavailable or still fails, download the **Windows Installer
   (.msi)** for the LTS release from <https://nodejs.org/en/download> and install
   it with the default options.

3. **Close and reopen PowerShell.** Node is only added to `PATH` for new
   processes; the old window will keep reporting that `node` is not recognized.

4. In the new window, verify the installation:

   ```powershell
   node -v
   npm -v
   ```

   Both should print version numbers.

5. Return to the harness folder, re-apply the process policy, and run the pilot:

   ```powershell
   cd "$env:USERPROFILE\Downloads\av-test-mb-main\browser-extension-test"
   Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
   Unblock-File .\Test-ExtensionDownloads.ps1
   .\Test-ExtensionDownloads.ps1 -HashDir "$env:USERPROFILE\Desktop\zips" -Limit 5
   ```

6. Keep the test browser open. If you closed it, start it again first:

   ```powershell
   .\Start-TestBrowser.ps1 -Browser Chrome
   ```

7. If `node -v` still fails, find where Node was installed:

   ```powershell
   where.exe node
   ```

   The usual location is `C:\Program Files\nodejs\node.exe`. If it is missing,
   add `C:\Program Files\nodejs\` to your user `PATH`, then open a new
   PowerShell window.

On the first test run, the wrapper automatically installs `playwright-core`; it
does not download another browser.

### "EPERM: operation not permitted" when writing results.csv

The test reached the report-writing step, but Windows denied creating
`results.csv`. This is usually Windows Security **Controlled folder access**
(ransomware protection) or a third-party antivirus protecting the output folder.
The default is `%USERPROFILE%\av-test-output`, which avoids the Desktop, but
antivirus software can protect other folders too.

Use a different output folder:

```powershell
.\Test-ExtensionDownloads.ps1 -HashDir "$env:USERPROFILE\Desktop\zips" -Limit 5 -OutDir "C:\av-test-output"
```

If that still fails, try a folder under Downloads:

```powershell
.\Test-ExtensionDownloads.ps1 -HashDir "$env:USERPROFILE\Desktop\zips" -Limit 5 -OutDir "$env:USERPROFILE\Downloads\av-test-output"
```

If Controlled folder access is the cause, open **Windows Security > Virus &
threat protection > Ransomware protection > Manage ransomware protection >
Controlled folder access** and allow `C:\Program Files\nodejs\node.exe`. Prefer
allowing Node.js or using a non-protected output folder over disabling
protection. The failed run folder contains no tested samples and can be deleted.

### Every sample is `BLOCKED (no-download-started)`

This means the first click did not produce a download. Check the failure
artifacts in `blocked-pages\<hash>.png`:

- If the screenshot shows the blue **Download** button on the
  `/download/<hash>/` confirmation page, update `extension-download-test.js`.
  Current versions click that button in the same tab or a new tab. Older
  versions could log `no final Download button` with `hasDownload=true` because
  the button's accessible label contained extra text.
- If it shows an hCaptcha or login page, complete it in the test browser. The
  script prints an `ACTION:` prompt and waits up to five minutes.
- If it shows an extension warning or block page, the extension blocked the page
  before the download could start. Try `-Mode direct` to see whether the
  download endpoint is also blocked, but that may still be page-level
  protection rather than a file scan.

The console prints `no final Download button:` or `no /download page appeared`
when it cannot find the confirmation page, including the page URL and
hCaptcha/login flags. Include that line and the screenshot when reporting a
false block.

### Chrome's download history says "Removed"

A finished sample can appear as **Removed** in Chrome's download list because the
harness renames the GUID-named download to `<hash>.zip`. Check the run folder to
see what the harness actually observed:

```powershell
$out = "$env:USERPROFILE\av-test-output"  # or the -OutDir you used
$run = Get-ChildItem $out -Directory | Sort-Object LastWriteTime -Descending | Select-Object -First 1
Get-ChildItem "$($run.FullName)\downloads" | Select-Object Name, Length, LastWriteTime
Get-Content "$($run.FullName)\reports\results.csv"
```

If the `<hash>.zip` files are present, the downloads were allowed. If the
extension removes files after a delay, increase the settle window so the harness
waits before deciding:

```powershell
.\Test-ExtensionDownloads.ps1 -HashDir "$env:USERPROFILE\Desktop\zips" -Limit 5 -SettleSeconds 60 -OutDir "C:\av-test-output"
```

Files removed within that window are recorded as `blocked`.

### "Could not connect to Chrome/Edge/Brave at 127.0.0.1:9222"

Start the test browser first, and keep it open:

```powershell
.\Start-TestBrowser.ps1 -Browser Chrome
```

If port 9222 is already used by another browser, use `-Port 9223` for both
scripts.

### hCaptcha keeps appearing

Complete the checkbox in the test browser. The script prints a prompt and waits
up to five minutes on the first sample. If the challenge reappears on every
sample, the profile's cookie is not being kept; check that you started the
browser with `Start-TestBrowser.ps1` and did not switch back to the default
profile.

### The extension is missing in the test browser

The dedicated profile starts empty. Install the extension in that window. If it
is an unpacked extension, open `chrome://extensions` (or `edge://extensions`),
enable **Developer mode**, and use **Load unpacked**.

### "No SHA256 hashes found"

The folder must contain files whose names include a 64-character hex SHA256. If
your files use a prefix, that is fine, for example `001_3c3fec....msi`; the
script extracts the hash. A separate `-HashFile` can also be used.

### Downloads are slow or time out

The site limits bulk downloads and samples can be large. Raise
`-TimeoutSeconds`, reduce the batch with `-Limit`, and wait before retrying if
MalwareBazaar starts rate-limiting.

### A save dialog appears for every file

In the test browser, open `chrome://settings/downloads` (or
`edge://settings/downloads`) and turn off **Ask where to save each file before
downloading**. The harness sets the download directory over DevTools, but a save
prompt still pauses the browser.

### The extension blocks the sample page itself

Try `-Mode direct`. If the extension blocks both the page and the download URL,
the run will show `blocked` or `error` with no file; that may be the extension's
page-level protection rather than its download scanner.

## Safety

- Keep the VM isolated and snapshotted.
- Do not execute the downloaded ZIPs or extracted payloads on the host.
- Do not commit downloaded samples or reports containing live hashes to a
  public repository.
- Follow MalwareBazaar's fair-use terms and your authorization for testing the
  endpoint/extension.
