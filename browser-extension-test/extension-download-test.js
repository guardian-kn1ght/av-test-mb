#!/usr/bin/env node
'use strict';

/*
 * Browser-extension download test for MalwareBazaar.
 *
 * This script attaches to a Chrome/Edge instance that was started with
 * --remote-debugging-port and a dedicated profile. It opens each MalwareBazaar
 * sample page, clicks the site's download link, and records whether the file
 * survived in the output folder. If the extension cancels the download, the
 * file never appears (or is removed), so it is counted as blocked.
 *
 * The extension itself is not bypassed or inspected. It stays enabled in the
 * browser, exactly as it would be during normal browsing.
 */

const fs = require('fs');
const fsp = fs.promises;
const path = require('path');
const { chromium } = require('playwright-core');

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const HOME = process.env.USERPROFILE || process.env.HOME || process.cwd();
const STAMP = new Date()
  .toISOString()
  .replace(/[:.]/g, '-')
  .replace('T', '_')
  .slice(0, 19);

const DEFAULTS = {
  hashDir: path.join(HOME, 'Desktop', 'zips'),
  hashFile: null,
  outRoot: path.join(HOME, 'av-test-output'),
  port: 9222,
  timeoutSec: 120,
  startTimeoutSec: 30,
  settleSec: 5,
  delaySec: 3,
  limit: 0,
  mode: 'page',
  keepScreenshots: true,
  sampleUrlTemplate: 'https://bazaar.abuse.ch/sample/{hash}/',
  downloadUrlTemplate: 'https://bazaar.abuse.ch/download/{hash}/',
};

function usage() {
  console.log(`
Usage: node extension-download-test.js [options]

Options:
  --hash-dir <dir>       Folder whose filenames contain SHA256 hashes
                         (default: %USERPROFILE%\\Desktop\\zips)
  --hash-file <file>     Extra file with one SHA256 per line
  --out <dir>            Output root (default: %USERPROFILE%\\av-test-output)
  --port <n>             Chrome/Edge DevTools port (default: 9222)
  --timeout <seconds>    Per-download wait (default: 120)
  --start-timeout <sec>  Max wait for a download to begin (default: 30)
  --settle <seconds>     Wait after completion before checking quarantine (default: 5)
  --delay <seconds>      Delay between samples (default: 3)
  --limit <n>            Test only the first n hashes
  --mode <page|direct>   page = open sample page and click its download link
                         direct = open /download/<hash>/ directly (default: page)
  --no-screenshots       Do not save screenshots on failures

Examples:
  node extension-download-test.js --hash-dir "C:\\Users\\win10\\Desktop\\zips"
  node extension-download-test.js --hash-file .\\hashes.txt --limit 5
  node extension-download-test.js --mode direct --out "C:\\Users\\win10\\av-test-output"

Start the browser first with:
  .\\Start-TestBrowser.ps1 -Browser Chrome
`);
}

function parseArgs(argv) {
  const args = { ...DEFAULTS };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    const next = () => {
      i += 1;
      if (i >= argv.length) {
        throw new Error(`Missing value for ${arg}`);
      }
      return argv[i];
    };

    switch (arg) {
      case '--hash-dir': args.hashDir = next(); break;
      case '--hash-file': args.hashFile = next(); break;
      case '--out': args.outRoot = next(); break;
      case '--port': args.port = Number(next()); break;
      case '--timeout': args.timeoutSec = Number(next()); break;
      case '--start-timeout': args.startTimeoutSec = Number(next()); break;
      case '--settle': args.settleSec = Number(next()); break;
      case '--delay': args.delaySec = Number(next()); break;
      case '--limit': args.limit = Number(next()); break;
      case '--mode': args.mode = next().toLowerCase(); break;
      case '--sample-url-template': args.sampleUrlTemplate = next(); break;
      case '--download-url-template': args.downloadUrlTemplate = next(); break;
      case '--no-screenshots': args.keepScreenshots = false; break;
      case '--help':
      case '-h': args.help = true; break;
      default: throw new Error(`Unknown argument: ${arg}`);
    }
  }

  if (!['page', 'direct'].includes(args.mode)) {
    throw new Error('--mode must be "page" or "direct"');
  }
  for (const key of ['port', 'timeoutSec', 'startTimeoutSec', 'settleSec', 'delaySec', 'limit']) {
    if (!Number.isFinite(args[key]) || args[key] < 0) {
      throw new Error(`Invalid numeric value for --${key}`);
    }
  }
  return args;
}

function findHashes(args) {
  const found = new Set();
  const addHash = (value) => {
    const match = String(value).match(/[a-f0-9]{64}/i);
    if (match) {
      found.add(match[0].toLowerCase());
    }
  };

  if (args.hashDir) {
    if (!fs.existsSync(args.hashDir)) {
      throw new Error(`Hash directory does not exist: ${args.hashDir}`);
    }
    for (const name of fs.readdirSync(args.hashDir)) {
      const full = path.join(args.hashDir, name);
      try {
        if (fs.statSync(full).isFile()) {
          addHash(name);
        }
      } catch {
        // Ignore unreadable entries and continue.
      }
    }
  }

  if (args.hashFile) {
    if (!fs.existsSync(args.hashFile)) {
      throw new Error(`Hash file does not exist: ${args.hashFile}`);
    }
    const text = fs.readFileSync(args.hashFile, 'utf8');
    for (const line of text.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('#')) {
        continue;
      }
      addHash(trimmed);
    }
  }

  let hashes = [...found].sort();
  if (args.limit > 0) {
    hashes = hashes.slice(0, args.limit);
  }
  return hashes;
}

function escapeCsv(value) {
  return `"${String(value == null ? '' : value).replace(/"/g, '""')}"`;
}

function uniquePath(dir, baseName) {
  let candidate = path.join(dir, baseName);
  if (!fs.existsSync(candidate)) {
    return candidate;
  }
  const ext = path.extname(baseName);
  const stem = path.basename(baseName, ext);
  for (let i = 1; i < 10000; i += 1) {
    candidate = path.join(dir, `${stem}-${i}${ext}`);
    if (!fs.existsSync(candidate)) {
      return candidate;
    }
  }
  throw new Error(`Could not find a unique filename for ${baseName}`);
}

function listNewFiles(dir, before) {
  const result = [];
  for (const name of fs.readdirSync(dir)) {
    if (before.has(name)) {
      continue;
    }
    const full = path.join(dir, name);
    let stat;
    try {
      stat = fs.statSync(full);
    } catch {
      continue;
    }
    if (!stat.isFile()) {
      continue;
    }
    result.push({ name, full, size: stat.size, mtimeMs: stat.mtimeMs });
  }
  return result;
}

function snapshotDir(dir) {
  const map = new Map();
  for (const name of fs.readdirSync(dir)) {
    const full = path.join(dir, name);
    try {
      const stat = fs.statSync(full);
      if (stat.isFile()) {
        map.set(name, { size: stat.size, mtimeMs: stat.mtimeMs });
      }
    } catch {
      // A file can disappear while it is being inspected; ignore it.
    }
  }
  return map;
}

async function waitForStableFile(fullPath, quietMs, maxMs) {
  const deadline = Date.now() + maxMs;
  let lastSize = -1;
  let lastChange = Date.now();

  while (Date.now() < deadline) {
    if (!fs.existsSync(fullPath)) {
      return false;
    }
    const stat = fs.statSync(fullPath);
    if (stat.size !== lastSize) {
      lastSize = stat.size;
      lastChange = Date.now();
    } else if (stat.size > 0 && Date.now() - lastChange >= quietMs) {
      return true;
    }
    await sleep(250);
  }
  return fs.existsSync(fullPath) && fs.statSync(fullPath).size > 0;
}

class DownloadWatcher {
  constructor(cdp, downloadDir, useBrowserEvents) {
    this.cdp = cdp;
    this.downloadDir = downloadDir;
    this.useBrowserEvents = useBrowserEvents;
    this.events = [];

    if (useBrowserEvents) {
      cdp.on('Browser.downloadWillBegin', (event) => {
        this.events.push({
          ...event,
          state: 'started',
          seenAt: Date.now(),
        });
      });
      cdp.on('Browser.downloadProgress', (event) => {
        const tracked = this.events.find((item) => item.guid === event.guid);
        if (tracked) {
          tracked.state = event.state;
          tracked.receivedBytes = event.receivedBytes;
          tracked.totalBytes = event.totalBytes;
        }
      });
    }
  }

  mark() {
    return this.events.length;
  }

  snapshot() {
    return snapshotDir(this.downloadDir);
  }

  async waitForOutcome({ before, eventStart, timeoutMs, startTimeoutMs }) {
    const deadline = Date.now() + timeoutMs;
    const startDeadline = Date.now() + Math.min(startTimeoutMs, timeoutMs);
    let startedEvent = null;
    let completedAt = null;

    while (Date.now() < deadline) {
      const newEvents = this.events.slice(eventStart);
      startedEvent = newEvents.find((event) => event.state === 'started')
        || newEvents.find((event) => event.state === 'completed')
        || startedEvent;

      const canceled = newEvents.find((event) => event.state === 'canceled');
      if (canceled) {
        return {
          status: 'blocked',
          reason: 'browser-canceled-download',
          event: canceled,
        };
      }

      const completedEvent = newEvents.find((event) => event.state === 'completed') || null;
      const allNewFiles = listNewFiles(this.downloadDir, before);
      const newFiles = allNewFiles.filter(
        (file) => !file.name.endsWith('.crdownload') && !file.name.endsWith('.partial')
      );
      if (allNewFiles.some((file) => file.name.endsWith('.crdownload') || file.name.endsWith('.partial'))) {
        startedEvent = startedEvent || { state: 'started' };
      }

      if (completedEvent) {
        if (!completedAt) {
          completedAt = Date.now();
        }
        const matched = newFiles.find((file) => file.name === completedEvent.guid)
          || newFiles.find((file) => file.name === completedEvent.suggestedFilename)
          || newFiles.slice().sort((a, b) => b.size - a.size)[0];

        if (matched && await waitForStableFile(matched.full, 1500, 15000)) {
          return {
            status: 'downloaded',
            reason: 'completed',
            file: matched,
            event: completedEvent,
          };
        }

        // A completed event with no file usually means the extension removed it.
        if (Date.now() - completedAt > 5000) {
          return {
            status: 'blocked',
            reason: 'completed-but-file-missing',
            event: completedEvent,
          };
        }
      }

      // Folder-monitoring fallback, or an event that never arrived.
      if (newFiles.length > 0) {
        const candidate = newFiles.slice().sort((a, b) => b.size - a.size)[0];
        if (await waitForStableFile(candidate.full, 1500, 15000)) {
          return {
            status: 'downloaded',
            reason: startedEvent ? 'file-appeared' : 'file-appeared-without-event',
            file: candidate,
            event: startedEvent || null,
          };
        }
      }

      if (!startedEvent && Date.now() >= startDeadline) {
        return {
          status: 'blocked',
          reason: 'no-download-started',
          event: null,
        };
      }

      await sleep(500);
    }

    if (startedEvent) {
      return {
        status: 'error',
        reason: 'download-timeout',
        event: startedEvent,
      };
    }
    return {
      status: 'blocked',
      reason: 'no-download-started',
      event: null,
    };
  }
}

async function waitForDownloadWithHumanActions(page, watcher, before, eventStart, args) {
  const noEventTimeoutMs = args.startTimeoutSec * 1000;
  const humanDeadline = Date.now() + 300000;
  let noEventSince = null;
  let lastMessage = '';

  while (Date.now() < humanDeadline) {
    const info = await pageInfo(page);
    if (info.checking || info.login) {
      noEventSince = null;
      const message = info.checking
        ? 'ACTION: solve the hCaptcha checkbox in the test browser window.'
        : 'ACTION: log in to MalwareBazaar in the test browser window.';
      if (message !== lastMessage) {
        console.log(`  ${message}`);
        lastMessage = message;
      }
      await sleep(3000);
      continue;
    }

    const outcome = await watcher.waitForOutcome({
      before,
      eventStart,
      timeoutMs: args.timeoutSec * 1000,
      startTimeoutMs: 5000,
    });
    if (outcome.status !== 'blocked' || outcome.reason !== 'no-download-started') {
      return outcome;
    }

    if (!noEventSince) {
      noEventSince = Date.now();
    }
    if (Date.now() - noEventSince > noEventTimeoutMs) {
      return outcome;
    }
    await sleep(2000);
  }

  return {
    status: 'error',
    reason: 'human-action-timeout',
    event: null,
  };
}

async function connectToBrowser(port) {
  const endpoint = `http://127.0.0.1:${port}`;
  try {
    return await chromium.connectOverCDP(endpoint, { timeout: 15000 });
  } catch (error) {
    throw new Error(
      `Could not connect to Chrome/Edge at ${endpoint}.\n` +
      `Start the test browser first:\n` +
      `  .\\Start-TestBrowser.ps1 -Browser Chrome\n` +
      `Then install the extension and log in once.\n` +
      `Details: ${error.message}`
    );
  }
}

async function configureDownloads(browser, context, page, downloadDir) {
  try {
    const cdp = await browser.newBrowserCDPSession();
    await cdp.send('Browser.setDownloadBehavior', {
      behavior: 'allowAndName',
      downloadPath: downloadDir,
      eventsEnabled: true,
    });
    return { cdp, useBrowserEvents: true };
  } catch (error) {
    console.warn(`Browser download events unavailable (${error.message}).`);
    console.warn('Falling back to folder monitoring. Canceled downloads will still be counted as blocked.');
    const cdp = await context.newCDPSession(page);
    await cdp.send('Page.setDownloadBehavior', {
      behavior: 'allow',
      downloadPath: downloadDir,
    });
    return { cdp, useBrowserEvents: false };
  }
}

async function ensurePage(context, currentPage) {
  if (currentPage && !currentPage.isClosed()) {
    return currentPage;
  }
  const pages = context.pages().filter((candidate) => !candidate.isClosed());
  return pages.find((candidate) => /^https?:/i.test(candidate.url())) || pages[0] || context.newPage();
}

async function pageInfo(page) {
  try {
    return await page.evaluate(() => {
      const nodes = Array.from(document.querySelectorAll('a,button,input[type="submit"]'));
      const visible = (el) => !!(el.offsetWidth || el.offsetHeight || el.getClientRects().length);
      const label = (el) => [
        el.innerText || '',
        el.value || '',
        el.getAttribute('aria-label') || '',
        el.getAttribute('title') || '',
        el.getAttribute('href') || '',
      ].join(' ').replace(/\s+/g, ' ').trim();

      const controls = nodes.filter((el) => {
        if (!visible(el) || el.disabled) {
          return false;
        }
        return /download/i.test(label(el));
      });
      const preferred = controls.find((el) => !el.closest('nav, header')) || controls[0] || null;

      return {
        title: document.title,
        url: location.href,
        readyState: document.readyState,
        checking: /checking your browser/i.test(document.title)
          || ((!!document.querySelector('.h-captcha')
            || !!document.querySelector('iframe[src*="hcaptcha"]')) && !preferred),
        login: /^\/login\/?/i.test(location.pathname),
        hasDownload: !!preferred,
        body: (document.body ? document.body.innerText : '').slice(0, 300),
      };
    });
  } catch (error) {
    return { title: '', url: page.url(), checking: false, login: false, hasDownload: false, body: '', error: error.message };
  }
}

async function waitForSamplePage(page, timeoutMs = 300000) {
  const deadline = Date.now() + timeoutMs;
  const noControlTimeoutMs = 20000;
  let noControlSince = null;
  let lastMessage = '';

  while (Date.now() < deadline) {
    if (page.isClosed()) {
      return { ready: false, reason: 'page-closed' };
    }

    const info = await pageInfo(page);
    if (info.hasDownload && !info.checking) {
      return { ready: true, ...info };
    }

    let message;
    if (info.checking) {
      noControlSince = null;
      message = 'ACTION: solve the hCaptcha checkbox in the test browser window.';
    } else if (info.login) {
      noControlSince = null;
      message = 'ACTION: log in to MalwareBazaar in the test browser window.';
    } else if (info.readyState === 'complete') {
      if (!noControlSince) {
        noControlSince = Date.now();
      }
      if (Date.now() - noControlSince > noControlTimeoutMs) {
        return { ready: false, reason: 'no-download-control', ...info };
      }
      message = 'Page loaded, but no download link was found.';
    } else {
      noControlSince = null;
      message = 'Waiting for the sample page and its download link...';
    }
    if (message !== lastMessage) {
      console.log(`  ${message}`);
      lastMessage = message;
    }
    await sleep(2000);
  }

  return { ready: false, reason: 'timeout', ...(await pageInfo(page)) };
}

async function clickDownloadLink(page, hash) {
  return page.evaluate((expectedHash) => {
    const nodes = Array.from(document.querySelectorAll('a,button,input[type="submit"]'));
    const visible = (el) => !!(el.offsetWidth || el.offsetHeight || el.getClientRects().length);
    const label = (el) => [
      el.innerText || '',
      el.value || '',
      el.getAttribute('aria-label') || '',
      el.getAttribute('title') || '',
    ].join(' ').replace(/\s+/g, ' ').trim();
    const href = (el) => el.getAttribute('href') || '';
    const badLabel = /anyway|proceed|allow|keep|ignore|risk|danger|unsafe/i;

    const exactLinks = nodes.filter((el) => {
      if (el.tagName !== 'A' || !visible(el) || el.disabled || el.closest('nav, header')) {
        return false;
      }
      const target = href(el);
      return target.includes(`/download/${expectedHash}`)
        || target.includes(`/download/${expectedHash}/`);
    });
    const looseControls = nodes.filter((el) => {
      if (!visible(el) || el.disabled || el.closest('nav, header') || badLabel.test(label(el))) {
        return false;
      }
      return /\bdownload\b/i.test(label(el));
    });
    const preferred = exactLinks.find((el) => !badLabel.test(label(el)))
      || looseControls.find((el) => el.tagName === 'BUTTON' && /\bdownload\b/i.test(label(el)))
      || looseControls.find((el) => /^download( sample)?\b/i.test(label(el)))
      || looseControls[0]
      || null;

    if (!preferred) {
      return { ok: false, reason: 'no-download-control' };
    }

    const info = {
      tag: preferred.tagName,
      text: label(preferred),
      href: href(preferred),
    };
    preferred.scrollIntoView({ block: 'center', inline: 'center' });
    preferred.click();
    return { ok: true, info };
  }, hash);
}

async function clickFinalDownloadButton(
  context,
  currentPage,
  hash,
  timeoutMs = 15000,
  hasDownloadStarted = () => false
) {
  const deadline = Date.now() + timeoutMs;
  let humanDeadline = null;
  let lastSeen = null;
  let lastMessage = '';

  while (Date.now() < deadline || (humanDeadline && Date.now() < humanDeadline)) {
    if (hasDownloadStarted()) {
      return null;
    }

    const pages = context.pages().filter((candidate) => !candidate.isClosed());
    const ordered = [currentPage, ...pages.filter((candidate) => candidate !== currentPage)]
      .filter((candidate) => candidate && !candidate.isClosed());

    for (const candidate of ordered) {
      const url = candidate.url();
      if (!/\/download\//i.test(url) || !url.includes(`/download/${hash}`)) {
        continue;
      }

      const info = await pageInfo(candidate);
      lastSeen = { page: candidate, info, url };

      if (info.checking || info.login) {
        if (!humanDeadline) {
          humanDeadline = Date.now() + 300000;
        }
        if (Date.now() >= humanDeadline) {
          return { page: candidate, clicked: null, info };
        }
        const message = info.checking
          ? 'ACTION: solve the hCaptcha checkbox on the download page in the test browser window.'
          : 'ACTION: log in to MalwareBazaar in the test browser window.';
        if (message !== lastMessage) {
          console.log(`  ${message}`);
          lastMessage = message;
        }
        await sleep(2000);
        break;
      }

      if (info.hasDownload) {
        const clicked = await clickDownloadLink(candidate, hash);
        if (clicked.ok) {
          return { page: candidate, clicked, info };
        }
      }
    }

    await sleep(500);
  }

  if (lastSeen) {
    console.log(
      `  no final Download button: ${lastSeen.url} ` +
      `(hasDownload=${lastSeen.info.hasDownload}, ` +
      `checking=${lastSeen.info.checking}, login=${lastSeen.info.login})`
    );
    return { page: lastSeen.page, clicked: null, info: lastSeen.info };
  }

  console.log(`  no /download page appeared after click (current: ${currentPage.url()})`);
  return null;
}

async function saveFailureArtifacts(page, dir, hash, enabled = true) {
  if (!enabled) {
    return;
  }
  try {
    await page.screenshot({
      path: path.join(dir, `${hash}.png`),
      fullPage: true,
      timeout: 15000,
    });
  } catch {
    // A screenshot is useful but never fatal.
  }
  try {
    const html = await page.content();
    fs.writeFileSync(path.join(dir, `${hash}.html`), html.slice(0, 500000), 'utf8');
  } catch {
    // Ignore.
  }
}

async function moveDownloadedFile(file, hash, event, downloadDir) {
  const suggested = event && event.suggestedFilename ? event.suggestedFilename : file.name;
  let extension = path.extname(suggested);
  if (!extension || /^\.\d+$/.test(extension)) {
    extension = path.extname(file.name);
  }
  if (!extension || /^\.\d+$/.test(extension)) {
    extension = '.zip';
  }

  const destination = uniquePath(downloadDir, `${hash}${extension}`);
  for (let attempt = 0; attempt < 30; attempt += 1) {
    try {
      await fsp.rename(file.full, destination);
      return destination;
    } catch (error) {
      if (!['EBUSY', 'EPERM', 'EACCES'].includes(error.code) || attempt === 29) {
        throw error;
      }
      await sleep(500);
    }
  }
  throw new Error(`Could not move ${file.full}`);
}

async function main() {
  let args;
  try {
    args = parseArgs(process.argv.slice(2));
  } catch (error) {
    console.error(error.message);
    usage();
    process.exit(2);
  }

  if (args.help) {
    usage();
    return;
  }

  const hashes = findHashes(args);
  if (hashes.length === 0) {
    console.error(`No SHA256 hashes found in ${args.hashDir}${args.hashFile ? ` or ${args.hashFile}` : ''}.`);
    process.exit(2);
  }

  const runDir = path.join(args.outRoot, `run-${STAMP}`);
  const downloadsDir = path.join(runDir, 'downloads');
  const reportsDir = path.join(runDir, 'reports');
  const failuresDir = path.join(runDir, 'blocked-pages');
  for (const dir of [downloadsDir, reportsDir, failuresDir]) {
    fs.mkdirSync(dir, { recursive: true });
  }

  const csvPath = path.join(reportsDir, 'results.csv');
  fs.writeFileSync(
    csvPath,
    'hash,status,reason,file,size,page_url,page_title,time\n',
    'utf8'
  );

  console.log('MalwareBazaar browser-extension download test');
  console.log(`  Hashes:    ${hashes.length}`);
  console.log(`  Download:  ${downloadsDir}`);
  console.log(`  Reports:   ${reportsDir}`);
  console.log(`  Mode:      ${args.mode}`);
  console.log('');

  let browser;
  try {
    browser = await connectToBrowser(args.port);
  } catch (error) {
    console.error(error.message);
    process.exit(2);
  }

  const context = browser.contexts()[0];
  if (!context) {
    console.error('Connected, but the browser has no default context.');
    process.exit(2);
  }

  let page = await ensurePage(context);
  await page.bringToFront().catch(() => {});
  const { cdp, useBrowserEvents } = await configureDownloads(
    browser,
    context,
    page,
    downloadsDir
  );
  const watcher = new DownloadWatcher(cdp, downloadsDir, useBrowserEvents);

  const results = [];
  let downloaded = 0;
  let blocked = 0;
  let errors = 0;
  const startedAt = new Date().toISOString();

  for (let index = 0; index < hashes.length; index += 1) {
    const hash = hashes[index];
    const prefix = `[${index + 1}/${hashes.length}] ${hash.slice(0, 12)}...`;
    const record = {
      hash,
      status: 'error',
      reason: '',
      file: '',
      size: '',
      page_url: '',
      page_title: '',
      time: new Date().toISOString(),
    };

    try {
      page = await ensurePage(context, page);
      await page.bringToFront().catch(() => {});

      const sampleUrl = (args.mode === 'direct'
        ? args.downloadUrlTemplate
        : args.sampleUrlTemplate).replace(/\{hash\}/g, hash);

      console.log(`${prefix} opening ${sampleUrl}`);
      try {
        await page.goto(sampleUrl, { waitUntil: 'domcontentloaded', timeout: 60000 });
      } catch (error) {
        // A navigation can be reported as aborted when it turns into a download.
        console.log(`  navigation note: ${error.message.split('\n')[0]}`);
      }

      if (args.mode === 'page') {
        const ready = await waitForSamplePage(page);
        const info = ready.ready ? ready : await pageInfo(page);
        record.page_url = info.url || page.url();
        record.page_title = info.title || '';

        if (!ready.ready) {
          record.status = 'error';
          record.reason = ready.reason || 'sample-page-not-ready';
          const needsHuman = !!(info.checking || info.login);
          if (info.checking) {
            record.reason = 'hcaptcha-not-completed';
          } else if (info.login) {
            record.reason = 'login-not-completed';
          }
          await saveFailureArtifacts(page, failuresDir, hash, args.keepScreenshots);
          console.log(
            `  ERROR (${record.reason})${needsHuman ? '; stopping because human action is required.' : ''}`
          );
          errors += 1;
          record.time = new Date().toISOString();
          fs.appendFileSync(csvPath, [
            record.hash, record.status, record.reason, record.file, record.size,
            record.page_url, record.page_title, record.time,
          ].map(escapeCsv).join(',') + '\n');
          results.push(record);
          if (needsHuman) {
            break;
          }
          await sleep(args.delaySec * 1000);
          continue;
        }

        const before = watcher.snapshot();
        const eventStart = watcher.mark();
        const clicked = await clickDownloadLink(page, hash);
        if (!clicked.ok) {
          record.status = 'error';
          record.reason = clicked.reason || 'click-failed';
          await saveFailureArtifacts(page, failuresDir, hash, args.keepScreenshots);
          console.log(`  ERROR (${record.reason})`);
          errors += 1;
          record.time = new Date().toISOString();
          fs.appendFileSync(csvPath, [
            record.hash, record.status, record.reason, record.file, record.size,
            record.page_url, record.page_title, record.time,
          ].map(escapeCsv).join(',') + '\n');
          results.push(record);
          await sleep(args.delaySec * 1000);
          continue;
        }
        console.log(`  clicked: ${clicked.info.text || clicked.info.href || clicked.info.tag}`);

        // MalwareBazaar often shows an intermediate /download/<hash>/ page with
        // a second Download button. It may open in the same tab or a new tab.
        const finalClick = await clickFinalDownloadButton(
          context,
          page,
          hash,
          undefined,
          () => watcher.events.length > eventStart
        );
        if (finalClick) {
          page = finalClick.page;
          record.page_url = page.url();
          if (finalClick.clicked) {
            console.log(`  clicked: ${finalClick.clicked.info.text || finalClick.clicked.info.href || finalClick.clicked.info.tag}`);
          }
        }

        const outcome = await waitForDownloadWithHumanActions(
          page,
          watcher,
          before,
          eventStart,
          args
        );

        if (outcome.status === 'downloaded' && outcome.file) {
          await sleep(args.settleSec * 1000);
          if (!fs.existsSync(outcome.file.full)) {
            record.status = 'blocked';
            record.reason = 'file-removed-after-download';
            console.log('  BLOCKED (file was removed after download)');
            blocked += 1;
            await saveFailureArtifacts(page, failuresDir, hash, args.keepScreenshots);
          } else {
            const destination = await moveDownloadedFile(
              outcome.file,
              hash,
              outcome.event,
              downloadsDir
            );
            await sleep(args.settleSec * 1000);
            if (!fs.existsSync(destination)) {
              record.status = 'blocked';
              record.reason = 'quarantined-after-download';
              console.log('  BLOCKED (file disappeared after completion)');
              blocked += 1;
            } else {
              const stat = fs.statSync(destination);
              record.status = 'downloaded';
              record.reason = 'kept';
              record.file = destination;
              record.size = stat.size;
              console.log(`  DOWNLOADED (${stat.size.toLocaleString()} bytes)`);
              downloaded += 1;
            }
          }
        } else if (outcome.status === 'blocked') {
          record.status = 'blocked';
          record.reason = outcome.reason;
          console.log(`  BLOCKED (${outcome.reason})`);
          blocked += 1;
          await saveFailureArtifacts(page, failuresDir, hash, args.keepScreenshots);
        } else {
          record.status = 'error';
          record.reason = outcome.reason;
          console.log(`  ERROR (${outcome.reason})`);
          errors += 1;
          await saveFailureArtifacts(page, failuresDir, hash, args.keepScreenshots);
        }
      } else {
        // Direct mode: the browser navigates to the download URL. The site may
        // first show the hCaptcha or login page; the helper handles that.
        record.page_url = page.url();
        const before = watcher.snapshot();
        const eventStart = watcher.mark();

        // A direct /download/<hash>/ URL can still be the confirmation page.
        const finalClick = await clickFinalDownloadButton(
          context,
          page,
          hash,
          undefined,
          () => watcher.events.length > eventStart
        );
        if (finalClick) {
          page = finalClick.page;
          record.page_url = page.url();
          if (finalClick.clicked) {
            console.log(`  clicked: ${finalClick.clicked.info.text || finalClick.clicked.info.href || finalClick.clicked.info.tag}`);
          }
        }

        const outcome = await waitForDownloadWithHumanActions(
          page,
          watcher,
          before,
          eventStart,
          args
        );

        if (outcome.status === 'downloaded' && outcome.file) {
          await sleep(args.settleSec * 1000);
          if (!fs.existsSync(outcome.file.full)) {
            record.status = 'blocked';
            record.reason = 'file-removed-after-download';
            blocked += 1;
            console.log('  BLOCKED (file was removed after download)');
          } else {
            const destination = await moveDownloadedFile(
              outcome.file,
              hash,
              outcome.event,
              downloadsDir
            );
            await sleep(args.settleSec * 1000);
            if (!fs.existsSync(destination)) {
              record.status = 'blocked';
              record.reason = 'quarantined-after-download';
              blocked += 1;
              console.log('  BLOCKED (file disappeared after completion)');
            } else {
              const stat = fs.statSync(destination);
              record.status = 'downloaded';
              record.reason = 'kept';
              record.file = destination;
              record.size = stat.size;
              downloaded += 1;
              console.log(`  DOWNLOADED (${stat.size.toLocaleString()} bytes)`);
            }
          }
        } else if (outcome.status === 'blocked') {
          record.status = 'blocked';
          record.reason = outcome.reason;
          blocked += 1;
          console.log(`  BLOCKED (${outcome.reason})`);
          await saveFailureArtifacts(page, failuresDir, hash, args.keepScreenshots);
        } else {
          record.status = 'error';
          record.reason = outcome.reason;
          errors += 1;
          console.log(`  ERROR (${outcome.reason})`);
          await saveFailureArtifacts(page, failuresDir, hash, args.keepScreenshots);
        }
      }
    } catch (error) {
      record.status = 'error';
      record.reason = `exception: ${error.message.split('\n')[0]}`;
      console.log(`  ERROR (${record.reason})`);
      errors += 1;
      try {
        await saveFailureArtifacts(page, failuresDir, hash, args.keepScreenshots);
      } catch {
        // Ignore screenshot errors.
      }
    }

    record.time = new Date().toISOString();
    if (!record.page_url) {
      record.page_url = page && !page.isClosed() ? page.url() : '';
    }
    if (!record.page_title) {
      try {
        record.page_title = page && !page.isClosed() ? await page.title() : '';
      } catch {
        record.page_title = '';
      }
    }

    fs.appendFileSync(csvPath, [
      record.hash, record.status, record.reason, record.file, record.size,
      record.page_url, record.page_title, record.time,
    ].map(escapeCsv).join(',') + '\n');
    results.push(record);

    console.log(
      `  totals: downloaded=${downloaded} blocked=${blocked} errors=${errors}`
    );
    console.log('');
    await sleep(args.delaySec * 1000);
  }

  const summary = {
    startedAt,
    finishedAt: new Date().toISOString(),
    total: hashes.length,
    tested: results.length,
    downloaded,
    blocked,
    errors,
    output: runDir,
    csv: csvPath,
    mode: args.mode,
    results,
  };
  fs.writeFileSync(
    path.join(reportsDir, 'summary.json'),
    JSON.stringify(summary, null, 2),
    'utf8'
  );

  console.log('=== SUMMARY ===');
  console.log(`Tested:     ${results.length}/${hashes.length}`);
  console.log(`Downloaded: ${downloaded}`);
  console.log(`Blocked:    ${blocked}`);
  console.log(`Errors:     ${errors}`);
  console.log(`Downloads:  ${downloadsDir}`);
  console.log(`Report:     ${csvPath}`);
  console.log(`Summary:    ${path.join(reportsDir, 'summary.json')}`);

  cdp.removeAllListeners?.();
  console.log('');
  console.log('Done. The test browser was left open.');
  await browser.close().catch(() => {});
}

main().catch((error) => {
  console.error(error.stack || error.message);
  process.exit(1);
});
