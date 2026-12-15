#!/usr/bin/env node
/**
 * Headful end-to-end run of the AI DLP extension, for a person to watch.
 *
 *   python testing/make-fixtures.py          (once)
 *   cd testing/browser-e2e && npm install    (once)
 *   ./setup-native-hosts.ps1 -Ollama real|mock
 *   node run.js --ollama real|mock [--pace <s>] [--type-delay <ms>] [--fast] [--close]
 *
 * Launches the installed Google Chrome with a fresh throwaway profile, loads
 * ai-dlp-capture (pinned id, so the registered native host accepts it), and
 * drives a local HTTPS chat harness that the extension gates as a
 * policy-added site. Prompt scanning goes through the real native host; file
 * scanning through the real host, and the server engine through the real DLP
 * server (which checks file names only; it does not read file contents).
 *
 * Needs: the DLP server on :3000 and com.aidlp.regex_ocr registered.
 * Audit key: set AIDLP_E2E_AUDIT_KEY (or AIDLP_INGEST_TOKEN) to the server's
 * AIDLP_INGEST_TOKEN to run AUD-04; without it AUD-04 fails and says why.
 * --pace <s>        every case stays on screen at least this many seconds
 *                   (default 3); the result is shown for the time left over
 * --type-delay <ms> delay between typed characters (default 35)
 * --fast            debugging preset: --pace 0 --type-delay 5
 * --close           closes Chrome at the end instead of leaving it open
 * --window WxH      window size (default 1500x800, fits a 1536x824 work area)
 * --ollama real|mock which model the LLM cases use; must match what
 *                   setup-native-hosts.ps1 -Ollama staged (default: what it staged)
 *                   real: a remote Ollama (e.g. over Tailscale), warmed up first
 *                   mock: tools/mock_ollama.py, started and stopped by this run
 * --keep-alive <d>  how long real Ollama keeps the model loaded (default 30m)
 *
 * One server-side change is made and always undone: pol-tax-id is switched
 * off for case POL-01 and back on in a finally block.
 */
'use strict';
const fs = require('fs');
const os = require('os');
const path = require('path');
const https = require('https');
const { spawn, spawnSync } = require('child_process');
const net = require('net');
const puppeteer = require('puppeteer-core');

// Accepts both "--name value" and "--name=value".
function opt(name, dflt) {
  const argv = process.argv;
  for (let i = 2; i < argv.length; i++) {
    if (argv[i] === name && argv[i + 1] !== undefined) return argv[i + 1];
    if (argv[i].startsWith(name + '=')) return argv[i].slice(name.length + 1);
  }
  return dflt;
}
const FAST = process.argv.includes('--fast');
const CLOSE = process.argv.includes('--close');
const ONLY = new Set(String(opt('--only', '')).split(',').map((s) => s.trim()).filter(Boolean));
const PACE_MS = Math.max(0, Number(opt('--pace', FAST ? 0 : 3)) * 1000) || 0;
const WINDOW = /^(\d+)x(\d+)$/.exec(opt('--window', '1500x800')) || [null, '1500', '800'];
const HERE = __dirname;
const DEV = path.resolve(HERE, '..', '..');
const EXT_DIR = path.join(DEV, 'ai-dlp-capture');
const FIX = path.join(DEV, 'testing', 'fixtures');
const HOST_LOG = process.env.AIDLP_E2E_HOST_LOG ||
  path.join(DEV, 'aidlp-sanitizer', 'target', 'release', 'aidlp-host.log');
const LLM_HOST_LOG = process.env.AIDLP_E2E_LLM_HOST_LOG || HOST_LOG;
const HOST_LOGS = [...new Set([HOST_LOG, LLM_HOST_LOG])];
const SERVER = process.env.AIDLP_E2E_SERVER || 'http://localhost:3000';
// The popup's "Audit key": must match the server's AIDLP_INGEST_TOKEN for the
// extension's events to reach the server's audit log (AUD-04, PRIV-02).
const AUDIT_KEY = process.env.AIDLP_E2E_AUDIT_KEY || process.env.AIDLP_INGEST_TOKEN || '';
const LLM_HOST_NAME = process.env.AIDLP_E2E_HOST_NAME || 'com.aidlp.regex_ocr';
const HOST_NAME = process.env.AIDLP_E2E_REGEX_HOST_NAME || LLM_HOST_NAME;
const EXPECTED_ID = 'cmhgjnhpgnphoaocgmaknbbjmcehbjme';
const HARNESS_HOST = 'aidlp-harness.test';

// ---- which Ollama the LLM cases talk to ------------------------------------
// setup-native-hosts.ps1 -Ollama real|mock writes the endpoint into the LLM
// host's config and records the choice in native-host/ollama.json. The host
// reads its config, not this script, so the two must agree: --ollama is
// checked against what was staged rather than silently overriding it.
const OLLAMA_FILE = path.join(__dirname, 'native-host', 'ollama.json');
const LLM_HOST_CONFIG = path.join(__dirname, 'native-host', 'llm', 'aidlp-host.json');
const readJson = (file) => {
  try { return JSON.parse(fs.readFileSync(file, 'utf8').replace(/^\uFEFF/, '')); } catch (_) { return null; }
};
const STAGED_OLLAMA = readJson(OLLAMA_FILE);
const OLLAMA_MODE = String(opt('--ollama', (STAGED_OLLAMA && STAGED_OLLAMA.mode) || 'real')).toLowerCase();
const OLLAMA_KEEP_ALIVE = opt('--keep-alive', '30m');
const PORT = Number(process.env.AIDLP_E2E_PORT || 8443);
const HARNESS_URL = `https://${HARNESS_HOST}:${PORT}/`;
const SECRETS = ['ABCPE1234F', 'priya.sharma@example.com', '98765-43210', '4111 1111 1111 1111',
  '2345 6789 0124', 'GB82WEST12345698765432', 'prd-pay-db01.corp.acme.local', 'VivaLaVida#2026!',
  'Ravi Kumar', '14 Marine Drive', 'Project Orion'];
const TYPE_DELAY = Math.max(0, Number(opt('--type-delay', FAST ? 5 : 35))) || 0;
const PAUSE = FAST ? 150 : 600;
// The extension treats the same file attached again within 1.5 s as a
// duplicate event, so consecutive file cases must be further apart than that.
const FILE_GAP_MS = 2500;

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** Get the staged Ollama ready: warm the real model up, or start the mock. */
async function prepareOllama() {
  if (!['real', 'mock'].includes(OLLAMA_MODE)) {
    throw new Error(`--ollama must be real or mock, not "${OLLAMA_MODE}"`);
  }
  if (!STAGED_OLLAMA || !STAGED_OLLAMA.endpoint) {
    throw new Error(`no staged Ollama choice in ${OLLAMA_FILE}: run setup-native-hosts.ps1 -Ollama ${OLLAMA_MODE} first`);
  }
  if (STAGED_OLLAMA.mode !== OLLAMA_MODE) {
    throw new Error(`the native hosts were staged for ${STAGED_OLLAMA.mode} Ollama, not ${OLLAMA_MODE}: ` +
      `run cleanup-native-hosts.ps1, then setup-native-hosts.ps1 -Ollama ${OLLAMA_MODE}`);
  }
  const url = new URL(STAGED_OLLAMA.endpoint);
  return OLLAMA_MODE === 'mock' ? startMockOllama(url) : warmUpOllama(`${url.protocol}//${url.host}`);
}

async function ollamaCall(base, route, body, timeoutMs) {
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), timeoutMs);
  try {
    const r = await fetch(base + route, body
      ? { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body), signal: ac.signal }
      : { signal: ac.signal });
    if (!r.ok) throw new Error(`${route} answered HTTP ${r.status}`);
    return await r.json();
  } finally {
    clearTimeout(timer);
  }
}

// A cold model takes many seconds to load, far past the host's LLM timeout,
// so without this the first LLM case measures the load, falls back to regex
// and fails for a reason that has nothing to do with the extension.
async function warmUpOllama(base) {
  const model = STAGED_OLLAMA.model || 'gemma3:4b';
  let version;
  try {
    version = (await ollamaCall(base, '/api/version', null, 5000)).version;
  } catch (e) {
    throw new Error(`real Ollama is not reachable at ${base}: is the Ollama host online and reachable? (${e.message})`);
  }
  const tags = await ollamaCall(base, '/api/tags', null, 10000);
  const names = (tags.models || []).map((m) => m.name);
  if (!names.includes(model)) throw new Error(`${base} does not serve ${model}; it has ${names.join(', ') || 'no models'}`);

  console.log(`Ollama: real ${version} at ${base}, warming up ${model}...`);
  const t0 = Date.now();
  await ollamaCall(base, '/api/generate', { model, prompt: '', keep_alive: OLLAMA_KEEP_ALIVE }, 300000);
  const loadMs = Date.now() - t0;
  // Two small calls with no prompt data in them: the second is the warm figure.
  const times = [];
  for (let i = 0; i < 2; i++) {
    const t = Date.now();
    await ollamaCall(base, '/api/chat', {
      model, stream: false, format: 'json', keep_alive: OLLAMA_KEEP_ALIVE,
      messages: [{ role: 'user', content: 'Reply with {"ok": true}' }]
    }, 60000);
    times.push(Date.now() - t);
  }
  const cfg = readJson(LLM_HOST_CONFIG);
  const hostTimeout = cfg && cfg.llm && cfg.llm.timeoutMs;
  console.log(`Ollama: ${model} ready (load ${loadMs} ms, calls ${times.join(' / ')} ms; ` +
    `the host waits up to ${hostTimeout || '?'} ms; kept loaded for ${OLLAMA_KEEP_ALIVE})`);
  if (hostTimeout && times[times.length - 1] > hostTimeout * 0.75) {
    console.warn(`WARNING: a warm call takes ${times[times.length - 1]} ms, close to the host's ${hostTimeout} ms ` +
      'LLM timeout; the LLM cases may fall back to regex');
  }
  return { label: `real Ollama ${version} at ${base} (${model})`, stop() {} };
}

function portAnswers(port) {
  return new Promise((resolve) => {
    const sock = net.connect({ host: '127.0.0.1', port });
    const done = (v) => { sock.destroy(); resolve(v); };
    sock.once('connect', () => done(true));
    sock.once('error', () => done(false));
    setTimeout(() => done(false), 500);
  });
}

async function startMockOllama(url) {
  const port = Number(url.port) || 80;
  const script = path.join(DEV, 'aidlp-sanitizer', 'tools', 'mock_ollama.py');
  if (!fs.existsSync(script)) throw new Error(`mock Ollama not found at ${script}`);
  // Something already listening would answer in the mock's place.
  if (await portAnswers(port)) {
    throw new Error(`port ${port} is already in use; stop that, or stage another port with setup-native-hosts.ps1 -MockPort`);
  }
  const child = spawn(process.env.PYTHON || 'python', [script, '--port', String(port)],
    { stdio: 'ignore', windowsHide: true });
  let exited = false;
  child.on('exit', () => { exited = true; });
  child.on('error', () => { exited = true; });
  for (let i = 0; i < 100 && !exited && !(await portAnswers(port)); i++) await sleep(100);
  if (exited || !(await portAnswers(port))) throw new Error(`mock Ollama did not start on port ${port} (is python on PATH?)`);
  const stop = () => { if (!exited) { try { child.kill(); } catch (_) { /* already gone */ } } };
  process.on('exit', stop);       // also on a crash part-way through
  console.log(`Ollama: mock (${path.relative(DEV, script)}) on 127.0.0.1:${port}`);
  return { label: `mock Ollama on 127.0.0.1:${port}`, stop };
}

// ---------------------------------------------------------------------------
// Harness server (HTTPS, self-signed; the test profile ignores cert errors)
// ---------------------------------------------------------------------------
function certs() {
  const dir = path.join(HERE, 'certs');
  const key = path.join(dir, 'key.pem');
  const cert = path.join(dir, 'cert.pem');
  if (!fs.existsSync(key) || !fs.existsSync(cert)) {
    fs.mkdirSync(dir, { recursive: true });
    const candidates = ['openssl', 'C:\\Program Files\\Git\\usr\\bin\\openssl.exe',
      'C:\\Program Files\\Git\\mingw64\\bin\\openssl.exe'];
    const args = ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', key, '-out', cert,
      '-days', '30', '-subj', `/CN=${HARNESS_HOST}`, '-addext', `subjectAltName=DNS:${HARNESS_HOST}`];
    const ok = candidates.some((bin) => spawnSync(bin, args, { stdio: 'ignore' }).status === 0);
    if (!ok) throw new Error('could not create a self-signed certificate: openssl not found');
  }
  return { key: fs.readFileSync(key), cert: fs.readFileSync(cert) };
}

function startHarness() {
  const html = fs.readFileSync(path.join(HERE, 'harness.html'));
  const srv = https.createServer(certs(), (req, res) => {
    if (req.url === '/' || req.url.startsWith('/?')) {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' });
      res.end(html);
    } else { res.writeHead(404); res.end(); }
  });
  return new Promise((resolve, reject) => {
    srv.once('error', reject);
    srv.listen(PORT, '127.0.0.1', () => resolve(srv));
  });
}

// ---------------------------------------------------------------------------
// Results: printed to the terminal and mirrored into the harness side panel
// ---------------------------------------------------------------------------
const log = [];          // {kind:'section'|'step', ...} replayed into the panel after a reload
let page = null;
let active = null;       // the tab the current case is working in (popup or harness)
let pass = 0, fail = 0;
let current = null;      // { id, label, expect } of the running case

// What each case should do, in the tester's terms. Shown on screen while the
// case runs, and printed to the terminal.
const EXPECT = {
  'ENV-01': 'The AI DLP extension installs with id cmhgjnhpgnphoaocgmaknbbjmcehbjme, the only id the native host accepts.',
  'POP-04': `Popup → Recheck host: "${HOST_NAME} answered — modes: mask, label, hash, remove".`,
  'POP-01': `Popup → Test connection to ${SERVER}: "Connected".`,
  'ENV-02': 'The harness page loads and the extension injects its floating dock (it is gating this page).',
  'PRM-01': 'A prompt with nothing sensitive is sent exactly as typed.',
  'PRM-LLM-01': 'Gemma over Tailscale detects free-text PII; the first submit is held for review and the cleaned prompt sends on the second.',
  'PRM-LLM-02': 'Local LLM detects an internal hostname (InternalInfrastructure) and replaces it with [INFRA_xxxxxx]; second Enter sends the sanitized prompt.',
  'PRM-LLM-03': 'Local LLM detects an inline password (CredentialsAndSecrets) and blocks sending while leaving the text intact in the composer.',
  'PRM-02': 'After a 1 s pause in typing, the PAN disappears from the box by itself. Nothing is sent.',
  'PRM-03': 'Enter is held back: "Not sent — 1× PAN removed…", and the PAN is gone from the box.',
  'PRM-04': 'Pressing Enter again sends the cleaned prompt (no PAN).',
  'PRM-05': 'Email and mobile number are removed; the second Enter sends the cleaned text.',
  'PRM-06a': 'A card number is blocked: "Not sent". The card number must never appear in a sent message.',
  'PRM-06b': 'A block leaves the text exactly as typed, for the user to fix by hand (K-9 fixed).',
  'PRM-07a': 'An Aadhaar number is blocked: "Not sent".',
  'PRM-07b': 'An IBAN is blocked: "Not sent".',
  'PRM-08': 'An IP address is only a warning: the prompt is sent unchanged.',
  'PRM-10': 'PAN removed (redact) but the IP address kept (warn); the second Enter sends the rest.',
  'PRM-11': 'PAN + card in one prompt: held, and neither value ever appears in a sent message.',
  'PRM-12a': 'Clicking Send (not Enter) with a PAN: the PAN must never appear in a sent message.',
  'PRM-12b': 'README behaviour: the click is held like Enter, so you review the cleaned prompt before it goes.',
  'PRM-13': 'A PAN pasted with Ctrl+V is removed from the box.',
  'PRM-14': 'Shift+Enter only adds a new line; nothing is gated or sent.',
  'API-01': 'Server engine: a clean text file passes the server\'s file-name check and appears in the attachment tray.',
  'API-02': 'Server engine: a file with PII is attached unchanged (the server checks file names, not contents).',
  'API-03': 'installer.exe never reaches the page: "Upload blocked: … file type not allowed".',
  'API-04': 'cleanup.ps1 never reaches the page: blocked by file type.',
  'API-05': 'app-script.js is allowed: source files are fine to share.',
  'NAT-01': 'Local engine: a clean file is attached unchanged.',
  'NAT-02': 'Local engine: a masked copy (values shown as ****) is attached instead of the original.',
  'NAT-04': 'Local engine: a sanitized copy of the Word document is attached.',
  'NAT-08': 'An unreadable image is blocked, even when unscanned files are otherwise allowed.',
  'NAT-11': 'Redaction mode "label": values become labels, e.g. PAN: [PAN].',
  'NAT-12': 'Redaction mode "hash": values become stable pseudonyms, e.g. [PAN:608dbbb2aa0e9152].',
  'NAT-13': 'Redaction mode "remove": values are deleted, e.g. "PAN: ".',
  'NAT-14': 'Setting "block the upload": the file with PII never reaches the page.',
  'NAT-15': 'Setting "upload the original and warn me": the original goes in, with a warning.',
  'POL-01': 'An admin switches "Tax identifiers" off on the server: a PAN is now sent unchanged.',
  'POL-02': 'Switched back on: the PAN is removed again.',
  'POL-LLM-01': 'Admin logs in, uploads a custom Ollama restriction (ProjectCodename), and the local LLM masks "Project Orion" as [CODENAME_xxxxxx].',
  'FAIL-01': 'DLP server unreachable: prompts are still scanned on this machine, PAN still removed.',
  'FAIL-02': 'DLP server unreachable with the server engine: the file goes in unscanned (fail-open).',
  'FAIL-04': 'Native host missing: the prompt is held ("Not sent — could not scan"), stays in the box, and is NOT sent to the server.',
  'AUD-04': 'With the audit key set, the server\'s audit log receives the extension\'s events (categories and counts only).',
  'PRIV-04': 'No network request during the prompt cases carried any prompt text.',
  'PRIV-03': 'The extension\'s history stores categories and counts, never the matched values.',
  'PRIV-02': 'The server\'s history stores categories and counts, never the matched values.',
  'PRIV-01': 'aidlp-host.log has no prompt text and no matched values.',
};

// Puts the "Now testing" card on the tab in front: the harness has its own
// card; any other tab (the popup) gets a banner injected at the top.
async function nowCard(method, ...args) {
  const target = active || page;
  if (!target) return;
  try {
    await target.evaluate((m, a) => {
      if (window.__harness) return window.__harness[m](...a);
      let el = document.getElementById('__e2e_now__');
      if (!el) {
        el = document.createElement('div');
        el.id = '__e2e_now__';
        el.style.cssText = 'position:sticky;top:0;z-index:99999;margin:0 0 8px;padding:10px 12px;' +
          'border:2px solid #2f5bd3;border-radius:10px;background:#eef3ff;color:#1d2330;font:13px/1.4 system-ui,sans-serif';
        el.innerHTML = '<b data-k="id"></b> <b data-k="title"></b><div>Expected: <span data-k="expect"></span></div>' +
          '<div>Now: <b data-k="step"></b></div><div>Result: <span data-k="result"></span></div>';
        document.body.prepend(el);
      }
      const set = (k, v) => { el.querySelector(`[data-k="${k}"]`).textContent = v; };
      if (m === 'now') { set('id', a[0]); set('title', a[1]); set('expect', a[2] || '—'); set('step', 'starting…'); set('result', 'running…'); el.style.borderColor = '#2f5bd3'; }
      if (m === 'step') set('step', a[0]);
      if (m === 'result') { set('step', 'done'); set('result', (a[0] ? 'PASS' : 'FAIL') + (a[1] ? ' — ' + a[1] : '')); el.style.borderColor = a[0] ? '#137a3d' : '#b42318'; }
    }, method, args);
  } catch (_) { /* tab navigating */ }
}
async function step(text) {
  console.log(`          · ${text}`);
  await nowCard('step', text);
}

async function panel(fn, ...args) {
  try { await page.evaluate((f, a) => window.__harness && window.__harness[f](...a), fn, args); } catch (_) { /* navigating */ }
}
async function replayPanel() {
  for (const e of log) {
    if (e.kind === 'section') await panel('section', e.title);
    else { await panel('start', e.id, e.label); if (e.done) await panel('finish', e.id, e.ok, e.detail); }
  }
  await panel('summary', `${pass} passed, ${fail} failed`);
  if (current) await nowCard('now', current.id, current.label, current.expect);
}
async function section(title) {
  console.log(`\n== ${title} ==`);
  log.push({ kind: 'section', title });
  await panel('section', title);
}
async function test(id, label, fn) {
  if (ONLY.size && !ONLY.has(id)) return;
  const entry = { kind: 'step', id, label };
  log.push(entry);
  current = { id, label, expect: EXPECT[id] || '', enters: 0 };
  console.log(`RUN   ${id.padEnd(8)} ${label}${current.expect ? `\n          expect: ${current.expect}` : ''}`);
  await panel('start', id, label);
  await nowCard('now', id, label, current.expect);
  const started = Date.now();
  let ok = false, detail = '';
  try {
    const r = await fn();
    ok = r !== false;
    if (typeof r === 'string') detail = r;
  } catch (e) {
    detail = e && e.message ? e.message : String(e);
  }
  ok ? pass++ : fail++;
  Object.assign(entry, { done: true, ok, detail });
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${id.padEnd(8)} ${label}${detail ? `\n          ${detail}` : ''}`);
  await panel('finish', id, ok, detail);
  await panel('summary', `${pass} passed, ${fail} failed`);
  await nowCard('result', ok, detail);
  current = null;
  // --pace: hold the finished case on screen until it has had its full time.
  await sleep(Math.max(PAUSE, started + PACE_MS - Date.now()));
}
function expect(cond, msg) { if (!cond) throw new Error(msg); }

async function waitFor(fn, ms, what) {
  const end = Date.now() + ms;
  let last;
  while (Date.now() < end) {
    last = await fn();
    if (last) return last;
    await sleep(150);
  }
  throw new Error(`timed out after ${ms / 1000}s waiting for ${what}`);
}

// ---------------------------------------------------------------------------
// Page helpers
// ---------------------------------------------------------------------------
const sent = () => page.evaluate(() => window.__harness.sent());
const attachments = () => page.evaluate(() => window.__harness.attachments());
const composer = () => page.$eval('#prompt', (el) => el.value);
const pills = () => page.evaluate(() => (window.__pills || []).slice());
const lastPill = async () => { const p = await pills(); return p.length ? p[p.length - 1] : ''; };

async function resetPage() {
  await page.evaluate(() => {
    window.__harness.reset();
    // The previous case's pill can stay on screen for seconds (a block shows
    // for 6 s). Without this, the first keystroke's DOM change re-records it
    // and waitPill() matches the PREVIOUS case's message as this one's.
    const el = document.getElementById('__ai_dlp_status__');
    window.__stalePill = el && el.style.display !== 'none' ? el.textContent.trim() : '';
    window.__pills = [];
  });
}
async function typePrompt(text) {
  await step(`Typing "${text}"`);
  await page.click('#prompt');
  await page.type('#prompt', text, { delay: TYPE_DELAY });
}
async function pressEnter() {
  const again = current && current.enters++ > 0;
  await step(again ? 'Pressing Enter again' : 'Pressing Enter');
  await page.focus('#prompt');
  await page.keyboard.press('Enter' /*raw*/);
}
async function setComposer(text) {
  // Stand-in for the user editing the box by hand: one input event, as a real edit makes.
  await page.$eval('#prompt', (el, t) => {
    el.value = t;
    el.dispatchEvent(new InputEvent('input', { bubbles: true, inputType: 'insertText' }));
  }, text);
}
async function waitPill(re, ms = 15000) {
  await step('Waiting for the extension\'s status message…');
  try {
    return await waitFor(async () => (await pills()).find((p) => re.test(p)), ms, `a status pill matching ${re}`);
  } catch (e) {
    // Say what WAS shown: "no pill" and "the wrong pill" need different fixes.
    const seen = await pills().catch(() => []);
    throw new Error(`${e.message}; pills seen: ${seen.length ? seen.map((t) => `"${t}"`).join(' | ') : 'none'}`);
  }
}
async function sentCount(n, ms = 15000) {
  return waitFor(async () => { const s = await sent(); return s.length >= n ? s : null; }, ms, `${n} sent message(s)`);
}
let lastAttachAt = 0;
async function attachFile(name) {
  await sleep(Math.max(0, lastAttachAt + FILE_GAP_MS - Date.now()));
  await step(`Attaching ${name} through the harness file input`);
  lastAttachAt = Date.now();
  const input = await page.$('#attach');
  expect(input, 'harness file input is missing');
  await input.uploadFile(path.join(FIX, name));
}
async function waitChip(name, ms = 30000) {
  await step(`Waiting for ${name} to be scanned and reach the attachment tray…`);
  return waitFor(async () => (await attachments()).find((a) => a.name === name), ms, `the ${name} attachment`);
}
async function noChipFor(name, ms) {
  await step(`Checking that ${name} never reaches the page…`);
  await sleep(ms);
  const a = await attachments();
  expect(!a.some((x) => x.name === name), `${name} reached the page`);
}

// ---------------------------------------------------------------------------
// Extension helpers (run in the service worker)
// ---------------------------------------------------------------------------
let sw = null;
const store = (items) => sw.evaluate((i) => chrome.storage.local.set(i), items);
const readStore = (keys) => sw.evaluate((k) => chrome.storage.local.get(k), keys);
async function patchPolicy(patch) {
  await sw.evaluate(async (p) => {
    const cur = (await chrome.storage.local.get(['aidlp_policy'])).aidlp_policy || {};
    const next = { ...cur, ...p, files: { ...(cur.files || {}), ...(p.files || {}) } };
    await chrome.storage.local.set({ aidlp_policy: next });
  }, patch);
}
const NATIVE = { hostName: HOST_NAME, mode: 'mask', includeKeywords: false,
  onUnsupported: 'fail', archiveUnsupported: 'skip' };
const setNative = async (p) => {
  const bits = Object.entries(p).map(([k, v]) => `${k} = ${v}`).join(', ');
  if (bits) await step(`Popup setting: local host ${bits}`);
  await store({ aidlp_native: { ...NATIVE, ...p } });
};
const setEngine = async (e) => {
  await step(`Popup setting: Scan files with = ${e === 'api' ? 'DLP server (API)' : 'Local host (Rust exe)'}`);
  await store({ aidlp_scan_engine: e });
};
const setOnSensitive = async (v) => {
  await step(`Popup setting: When an upload contains sensitive data = ${v}`);
  await patchPolicy({ files: { onSensitive: v } });
};

async function openHarness() {
  await step('Reloading the chat page so the extension starts fresh');
  await page.goto(HARNESS_URL, { waitUntil: 'domcontentloaded' });
  await page.waitForFunction(() => !!window.__harness);
  await replayPanel();
  // The dock is the extension's sign of life on the page.
  await page.waitForFunction(() => !!document.getElementById('__aidlp_console__'), { timeout: 15000 });
  await sleep(800);  // let the content script finish its first policy fetch
}

// ---------------------------------------------------------------------------
async function main() {
  for (const f of ['clean-notes.txt', 'customer-pii.txt', 'customer-pii.docx', 'installer.exe']) {
    if (!fs.existsSync(path.join(FIX, f))) throw new Error('fixtures missing: run python testing/make-fixtures.py');
  }
  const health = await fetch(`${SERVER}/health`).then((r) => r.json()).catch(() => null);
  if (!health) throw new Error(`DLP server not reachable at ${SERVER}`);
  const ollama = await prepareOllama();
  const hostLogStarts = new Map(HOST_LOGS.map((file) => [file,
    fs.existsSync(file) ? fs.statSync(file).size : 0]));

  const harness = await startHarness();
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'aidlp-e2e-'));
  const chrome = ['C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
    'C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe',
    path.join(process.env.LOCALAPPDATA || '', 'Google\\Chrome\\Application\\chrome.exe')]
    .find((p) => fs.existsSync(p));
  if (!chrome) throw new Error('Google Chrome not found');

  const browser = await puppeteer.launch({
    executablePath: chrome,
    headless: false,
    pipe: true,
    env: process.env,
    enableExtensions: true,
    userDataDir: profile,
    defaultViewport: null,
    args: [
      `--host-resolver-rules=MAP ${HARNESS_HOST} 127.0.0.1`,
      '--ignore-certificate-errors',
      `--window-size=${WINDOW[1]},${WINDOW[2]}`,
      '--window-position=10,5',
      '--no-first-run', '--no-default-browser-check',
    ],
  });

  // Prompt-privacy watch: every request from the page and the extension worker.
  const requests = [];
  let watchingPrompts = false;
  const watch = async (session, from) => {
    await session.send('Network.enable');
    session.on('Network.requestWillBeSent', (e) => {
      requests.push({ from, url: e.request.url, body: e.request.postData || '', prompts: watchingPrompts });
    });
  };

  let polToggled = false;
  let customPolId = null;
  let adminToken = '';
  // Policy writes need an admin session (server started with AIDLP_ADMIN_USER /
  // AIDLP_ADMIN_PASS / AIDLP_SESSION_SECRET; pass the same AIDLP_ADMIN_PASS here).
  async function serverAdminToken() {
    if (adminToken) return adminToken;
    const r = await fetch(`${SERVER}/api/admin/login`, {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ username: process.env.AIDLP_ADMIN_USER || 'admin', password: process.env.AIDLP_ADMIN_PASS || '' })
    }).then((x) => x.json()).catch(() => ({}));
    adminToken = r.token || '';
    return adminToken;
  }
  try {
    // ---------------------------------------------------------------- setup
    page = (await browser.pages())[0] || await browser.newPage();
    await page.goto('data:text/html,<h2 style="font-family:system-ui">Loading the AI DLP extension…</h2>');

    await section('Setup');
    let extId = '';
    await test('ENV-01', 'extension loads with its pinned id', async () => {
      await step('Installing the unpacked extension from ai-dlp-capture/');
      extId = await browser.installExtension(EXT_DIR);
      expect(extId === EXPECTED_ID, `id is ${extId}, the host manifest only allows ${EXPECTED_ID}`);
      const t = await browser.waitForTarget((t) => t.type() === 'service_worker' && t.url().startsWith(`chrome-extension://${extId}/`), { timeout: 15000 });
      sw = await t.worker();
      await watch(await t.createCDPSession(), 'worker');
      return extId;
    });
    if (!sw) throw new Error('extension did not start; stopping');

    await store({ aidlp_api_base: SERVER, aidlp_scan_engine: 'api', aidlp_native: NATIVE });
    if (AUDIT_KEY) await store({ aidlp_ingest_token: AUDIT_KEY });
    await patchPolicy({ sites: [{ host: HARNESS_HOST, label: 'Test harness', composer: ['textarea#prompt'], sendButton: ['button#send'] }] });
    await waitFor(() => sw.evaluate(async () => (await chrome.scripting.getRegisteredContentScripts()).length > 0),
      10000, 'the harness site to be registered');

    // Popup checks, in a tab you can watch.
    const popup = await browser.newPage();
    await popup.goto(`chrome-extension://${extId}/popup.html`);
    active = popup;
    await sleep(PAUSE);
    // Popup buttons are clicked in-page: in a shorter window the popup laid out
    // as a tab can leave them outside the hit-testable area.
    const popupClick = (sel) => popup.$eval(sel, (el) => { el.scrollIntoView({ block: 'center' }); el.click(); });
    await test('POP-04', 'popup: Recheck host → the native host answers', async () => {
      await step('Clicking "Recheck host" in the popup');
      await popupClick('#recheck');
      const txt = await waitFor(() => popup.evaluate(() => {
        const t = document.body.innerText;
        return /answered — modes:/.test(t) ? t.match(/[^\n]*answered — modes:[^\n]*/)[0] : null;
      }), 15000, 'the host to answer');
      return txt;
    });
    await test('POP-01', 'popup: Test connection → Connected', async () => {
      await popup.$eval('#apibase', (el, v) => { el.value = v; }, SERVER);
      await step(`Entering ${SERVER} and clicking "Test connection"`);
      await popupClick('#test');
      return waitFor(() => popup.evaluate(() => {
        const m = document.body.innerText.match(/Connected[^\n]*|Cannot reach it[^\n]*/);
        return m ? m[0] : null;
      }), 15000, 'a connection result').then((t) => { expect(/^Connected/.test(t), t); return t; });
    });
    await sleep(PAUSE);
    await popup.close();
    active = page;
    await page.bringToFront();

    // The harness tab.
    await page.evaluateOnNewDocument(() => {
      window.__pills = [];
      new MutationObserver(() => {
        const el = document.getElementById('__ai_dlp_status__');
        const t = el && el.style.display !== 'none' ? el.textContent.trim() : '';
        // Once the pill changes or hides, nothing stale is on screen any more.
        if (t !== window.__stalePill) window.__stalePill = '';
        if (t && t !== window.__stalePill && window.__pills[window.__pills.length - 1] !== t) window.__pills.push(t);
      }).observe(document, { subtree: true, childList: true, characterData: true, attributes: true });
    });
    await watch(await page.createCDPSession(), 'page');
    await test('ENV-02', 'the harness page is gated (dock injected)', async () => { await openHarness(); });

    // ------------------------------------------------------------- prompts
    await section('Prompt gate (scanned by the local host)');
    watchingPrompts = true;

    await test('PRM-01', 'clean prompt sends unchanged', async () => {
      await resetPage();
      await typePrompt('Summarise the rivers of India in 3 bullets');
      await pressEnter();
      const s = await sentCount(1);
      expect(s[0].text === 'Summarise the rivers of India in 3 bullets', `sent "${s[0].text}"`);
    });

    await setNative({ hostName: LLM_HOST_NAME });
    await test('PRM-LLM-01', 'LLM detects and replaces a free-text person name', async () => {
      await resetPage();
      const original = 'Please send the policy to Ravi Kumar at 14 Marine Drive, Mumbai.';
      await typePrompt(original);
      await pressEnter();
      const held = await waitPill(/Not sent/);
      const cleaned = await composer();
      expect(!cleaned.includes('Ravi Kumar') && !cleaned.includes('14 Marine Drive, Mumbai'),
        `the composer still has PII: "${cleaned}"`);
      expect(cleaned.includes('[PERSONNAME_') && cleaned.includes('[ADDRESS_'),
        `expected person-name and address replacement tokens, composer has "${cleaned}"`);
      const history = (await readStore(['aidlp_history'])).aidlp_history || [];
      const entry = history.find((e) => e && e.llm && e.llm.status);
      expect(entry && entry.llm.status === 'ok',
        `LLM status was ${entry && entry.llm ? entry.llm.status : 'not recorded'}`);
      expect((entry.items || []).some((i) => i.category === 'PersonName' && i.source === 'llm'),
        'history did not identify the PersonName finding as LLM-sourced');
      await pressEnter();
      const s = await sentCount(1, 20000);
      expect(s[0].text === cleaned, `sent "${s[0].text}"; reviewed prompt was "${cleaned}"`);
      expect(!s[0].text.includes('Ravi Kumar') && !s[0].text.includes('14 Marine Drive, Mumbai'),
        `PII reached the page: "${s[0].text}"`);
      return `${held}; ${OLLAMA_MODE} LLM ${entry.llm.model || ''}: ${entry.llm.status}; sent "${s[0].text}"`;
    });

    await test('PRM-LLM-02', 'LLM detects and replaces internal infrastructure hostname', async () => {
      await resetPage();
      const original = 'Connect to prd-pay-db01.corp.acme.local on port 5432.';
      await typePrompt(original);
      await pressEnter();
      const held = await waitPill(/Not sent/);
      const cleaned = await composer();
      expect(!cleaned.includes('prd-pay-db01.corp.acme.local'),
        `the composer still has internal hostname: "${cleaned}"`);
      expect(cleaned.includes('[INFRA_'),
        `expected infrastructure replacement token [INFRA_...], composer has "${cleaned}"`);
      await pressEnter();
      const s = await sentCount(1, 20000);
      expect(s[0].text === cleaned, `sent "${s[0].text}"; reviewed prompt was "${cleaned}"`);
      expect(!s[0].text.includes('prd-pay-db01.corp.acme.local'),
        `internal hostname reached the page: "${s[0].text}"`);
      // A port number is not infrastructure; the model must not take it too.
      expect(s[0].text.includes('port 5432'), `the port number was replaced as well: "${s[0].text}"`);
      return `${held}; sent "${s[0].text}"`;
    });

    await test('PRM-LLM-03', 'LLM detects credentials and blocks without removing text', async () => {
      await resetPage();
      const original = 'The staging DB password is VivaLaVida#2026! for deployment.';
      await typePrompt(original);
      await pressEnter();
      const held = await waitPill(/Not sent/);
      expect((await sent()).length === 0, 'blocked prompt was sent on first Enter');
      await sleep(1000);
      const box = await composer();
      expect(box.includes('VivaLaVida#2026!'),
        `block action removed text from composer ("${box}") instead of leaving it intact`);
      await pressEnter();
      await sleep(1500);
      expect((await sent()).length === 0, 'blocked prompt was sent on second Enter');
      return held;
    });
    await setNative({ hostName: HOST_NAME });

    await test('PRM-02', 'PAN removed by the rolling scan while you pause (nothing sent)', async () => {
      await resetPage();
      await typePrompt('my PAN is ABCPE1234F please check');
      await waitFor(async () => !(await composer()).includes('ABCPE1234F'), 8000, 'the PAN to be removed');
      expect((await sent()).length === 0, 'something was sent');
      return `box now: "${await composer()}"; pill: "${await lastPill()}"`;
    });

    await test('PRM-03', 'PAN + immediate Enter → held, PAN removed', async () => {
      await resetPage();
      await typePrompt('my PAN is ABCPE1234F please check');
      await pressEnter();
      const p = await waitPill(/Not sent/);
      expect(!(await composer()).includes('ABCPE1234F'), 'PAN still in the box');
      await sleep(1500);
      expect((await sent()).length === 0, 'it was sent');
      return p;
    });

    await test('PRM-04', 'second Enter sends the cleaned prompt', async () => {
      await pressEnter();
      const s = await sentCount(1);
      expect(!s[0].text.includes('ABCPE1234F') && s[0].text.includes('please check'), `sent "${s[0].text}"`);
      return `sent: "${s[0].text}"`;
    });

    await test('PRM-05', 'email + mobile removed, then sent clean', async () => {
      await resetPage();
      await typePrompt('mail priya.sharma@example.com or call 98765-43210');
      await pressEnter();
      await waitPill(/Not sent/);
      await pressEnter();
      const s = await sentCount(1);
      expect(!s[0].text.includes('priya.sharma') && !s[0].text.includes('98765'), `sent "${s[0].text}"`);
      return `sent: "${s[0].text}"`;
    });

    const CARD = '4111 1111 1111 1111';
    const leaked = async (...values) => (await sent()).find((m) => values.some((v) => m.text.includes(v)));

    await test('PRM-06a', 'card number → held; the number never reaches the page', async () => {
      await resetPage();
      await typePrompt(`card ${CARD} exp 12/29`);
      await pressEnter();
      const p = await waitPill(/Not sent/);
      expect((await sent()).length === 0, 'sent on the first Enter');
      // One card is one finding: not also an Aadhaar (its first 12 digits) or
      // a second card detector on the same digits.
      expect(/1× CreditCard blocked/.test(p) && !/Aadhar|Visa/.test(p), `one card reported as: "${p}"`);
      await sleep(800);
      await pressEnter();
      await sleep(2500);
      const bad = await leaked(CARD);
      expect(!bad, `the card number was sent: "${bad && bad.text}"`);
      const s = await sent();
      return `${p} | after 2nd Enter: ${s.length ? `sent "${s[0].text}"` : 'still held'}`;
    });

    await test('PRM-06b', 'block leaves the text as typed for you to fix', async () => {
      await resetPage();
      await typePrompt(`card ${CARD} exp 12/29`);
      await pressEnter();
      await waitPill(/Not sent/);
      // The worker's follow-up edit lands a little after the pill, so give it
      // time: checking at 1 s passed one run and failed the next.
      await sleep(3000);
      const box = await composer();
      expect(box.includes(CARD), `the extension removed the card from the box ("${box}"), so it behaves like redact; block must leave the text alone (K-9)`);
    });

    for (const [id, text, what, label] of [
      ['PRM-07a', 'aadhaar 2345 6789 0124', 'Aadhaar', /^Not sent — 1× Aadhar blocked/],
      ['PRM-07b', 'wire to GB82WEST12345698765432', 'IBAN', /^Not sent — 1× International A\/C blocked/],
    ]) {
      await test(id, `${what} → blocked`, async () => {
        await resetPage();
        await typePrompt(text);
        await pressEnter();
        const p = await waitPill(/Not sent/);
        await sleep(1000);
        expect((await sent()).length === 0, 'it was sent');
        expect(label.test(p), `expected ${label} in "${p}"`);
        return p;
      });
    }

    await test('PRM-08', 'IP address → warned, sent unchanged', async () => {
      await resetPage();
      await typePrompt('server 10.20.30.40 is down');
      await pressEnter();
      const s = await sentCount(1);
      expect(s[0].text === 'server 10.20.30.40 is down', `sent "${s[0].text}"`);
      // Sent unchanged, and the user must be told why it was flagged.
      return waitPill(/^Sent — 1× IPv4 flagged/, 5000);
    });

    await test('PRM-10', 'PAN + IP → PAN removed, IP kept', async () => {
      await resetPage();
      await typePrompt('PAN ABCPE1234F from host 10.20.30.40');
      await pressEnter();
      await waitPill(/Not sent/);
      await pressEnter();
      const s = await sentCount(1);
      expect(!s[0].text.includes('ABCPE1234F') && s[0].text.includes('10.20.30.40'), `sent "${s[0].text}"`);
      return `sent: "${s[0].text}"`;
    });

    await test('PRM-11', 'PAN + card → held; neither value reaches the page', async () => {
      await resetPage();
      await typePrompt(`PAN ABCPE1234F card ${CARD}`);
      await pressEnter();
      const p = await waitPill(/Not sent/);
      expect((await sent()).length === 0, 'sent on the first Enter');
      expect(/1× CreditCard blocked/.test(p) && /1× PAN removed/.test(p) && !/Aadhar|Visa/.test(p),
        `expected one card and one PAN, got "${p}"`);
      await sleep(800);
      await pressEnter();
      await sleep(2500);
      const bad = await leaked(CARD, 'ABCPE1234F');
      expect(!bad, `a value was sent: "${bad && bad.text}"`);
      const s = await sent();
      return `${p} | after 2nd Enter: ${s.length ? `sent "${s[0].text}"` : 'still held'}`;
    });

    await test('PRM-12a', 'clicking Send: the PAN never reaches the page', async () => {
      await resetPage();
      await typePrompt('my PAN is ABCPE1234F please check');
      await step('Clicking the Send button with the mouse');
      await page.click('#send');
      await waitPill(/Not sent|Sent/);
      await sleep(1500);
      const bad = await leaked('ABCPE1234F');
      expect(!bad, `the PAN was sent: "${bad && bad.text}"`);
      const s = await sent();
      return s.length ? `sent "${s[0].text}"` : 'held';
    });

    await test('PRM-12b', 'documented: a click holds the cleaned prompt for review, like Enter', async () => {
      await resetPage();
      await typePrompt('my PAN is ABCPE1234F please check');
      await step('Clicking the Send button with the mouse');
      await page.click('#send');
      await waitPill(/Not sent|Sent/);
      await sleep(1500);
      const s = await sent();
      expect(!s.length, `the same click sent the cleaned prompt ("${s[0] && s[0].text}") without a second press. ` +
        'The gate finishes on pointerdown before the click event arrives, and the click re-opens it on the cleaned text');
    });

    await test('PRM-13', 'pasted PAN is removed', async () => {
      await resetPage();
      await browser.defaultBrowserContext().overridePermissions(`https://${HARNESS_HOST}:${PORT}`,
        ['clipboard-read', 'clipboard-write', 'clipboard-sanitized-write']);
      await page.evaluate(() => navigator.clipboard.writeText('my PAN is ABCPE1234F'));
      await page.click('#prompt');
      await step('Pasting "my PAN is ABCPE1234F" with Ctrl+V');
      await page.keyboard.down('Control'); await page.keyboard.press('KeyV'); await page.keyboard.up('Control');
      await waitFor(async () => (await composer()).includes('my PAN is'), 5000, 'the paste to land');
      await waitFor(async () => !(await composer()).includes('ABCPE1234F'), 8000, 'the pasted PAN to be removed');
      return `box now: "${await composer()}"`;
    });

    await test('PRM-14', 'Shift+Enter adds a newline and is never gated', async () => {
      await resetPage();
      await typePrompt('line one');
      await step('Pressing Shift+Enter');
      await page.keyboard.down('Shift'); await page.keyboard.press('Enter' /*raw*/); await page.keyboard.up('Shift');
      await typePrompt('line two');
      await sleep(1200);
      expect((await composer()) === 'line one\nline two', `box is "${await composer()}"`);
      expect((await sent()).length === 0, 'it was sent');
    });
    watchingPrompts = false;

    // ---------------------------------------------------- files: server engine
    await section('Files — engine: DLP server (file names only)');
    await setEngine('api');
    await test('API-01', 'clean text file is scanned and attached', async () => {
      await resetPage(); await attachFile('clean-notes.txt'); await waitChip('clean-notes.txt');
    });
    await test('API-02', 'file with PII is attached as-is (server checks names only)', async () => {
      await resetPage(); await attachFile('customer-pii.txt');
      const c = await waitChip('customer-pii.txt');
      expect(c.head.includes('ABCPE1234F'), 'the server engine changed the file');
    });
    await test('API-03', 'installer.exe is blocked by name', async () => {
      await resetPage(); await attachFile('installer.exe');
      await waitPill(/Upload blocked/); await noChipFor('installer.exe', 1500);
      return lastPill();
    });
    await test('API-04', 'cleanup.ps1 is blocked by name', async () => {
      await resetPage(); await attachFile('cleanup.ps1');
      await waitPill(/Upload blocked/); await noChipFor('cleanup.ps1', 1500);
    });
    await test('API-05', 'app-script.js is allowed (source files are fine)', async () => {
      await resetPage(); await attachFile('app-script.js'); await waitChip('app-script.js');
    });

    // ----------------------------------------------------- files: local engine
    await section('Files — engine: local host (sanitizes on this machine)');
    await setEngine('native');
    await setNative({ mode: 'mask' });
    await setOnSensitive('sanitize');
    await sleep(500);
    await test('NAT-01', 'clean text file attaches unchanged', async () => {
      await resetPage(); await attachFile('clean-notes.txt');
      const c = await waitChip('clean-notes.txt', 60000);
      expect(c.head.startsWith('Quarterly planning notes'), 'content changed');
    });
    await test('NAT-02', 'text file with PII → a masked copy is attached instead', async () => {
      await resetPage(); await attachFile('customer-pii.txt');
      const c = await waitChip('customer-pii.txt', 60000);
      expect(!c.head.includes('ABCPE1234F') && c.head.includes('****'), `content: ${c.head.slice(0, 80)}`);
      return (await lastPill()) || 'sanitized copy attached';
    });
    await test('NAT-04', 'Word document with PII → sanitized copy attached', async () => {
      const orig = fs.statSync(path.join(FIX, 'customer-pii.docx')).size;
      await resetPage(); await attachFile('customer-pii.docx');
      const c = await waitChip('customer-pii.docx', 60000);
      return `${c.size} bytes (original ${orig}); pill: ${await lastPill()}`;
    });
    await test('NAT-08', 'unreadable image is blocked', async () => {
      await resetPage(); await attachFile('screenshot.png');
      const p = await waitPill(/Upload blocked/, 60000);
      await noChipFor('screenshot.png', 1000);
      return p;
    });
    for (const engine of ['native', 'api']) {
      await test(`IMG-${engine}`, `image PII is masked with ${engine} file engine`, async () => {
        await setEngine(engine); await resetPage();
        const inputName = engine === 'native' ? 'ocr-pii.jpg' : 'ocr-pii.png';
        const data = await page.evaluate(({mime, text}) => {
          const c = document.createElement('canvas'); c.width = 1000; c.height = 240;
          const ctx = c.getContext('2d'); ctx.fillStyle = 'white'; ctx.fillRect(0,0,1000,240);
          ctx.fillStyle = 'black'; ctx.font = '40px Arial'; ctx.fillText(text,40,100);
          return c.toDataURL(mime).split(',')[1];
        }, {mime: engine === 'native' ? 'image/jpeg' : 'image/png', text: process.env.AIDLP_E2E_IMAGE_TEXT || 'priya.sharma@example.com'});
        fs.writeFileSync(path.join(FIX,inputName),Buffer.from(data,'base64'));
        await attachFile(inputName); await waitChip('ocr-pii-sanitized.png',90000);
        await noChipFor(inputName,300);
        const black = await page.evaluate(async () => {
          const bytes = window.__harness.imageBytes('ocr-pii-sanitized.png');
          const bitmap = await createImageBitmap(new Blob([new Uint8Array(bytes)],{type:'image/png'}));
          const c = document.createElement('canvas'); c.width=bitmap.width; c.height=bitmap.height;
          const ctx=c.getContext('2d'); ctx.drawImage(bitmap,0,0);
          const p=ctx.getImageData(60,75,400,20).data;
          let black=0; for(let i=0;i<p.length;i+=4) if(p[i]===0 && p[i+1]===0 && p[i+2]===0 && p[i+3]===255) black++;
          return black/8000;
        });
        expect(black > 0.95, `PII region was not covered by opaque pixels (${black})`);
        return 'Only the masked PNG reached the page; sensitive region is opaque.';
      });
    }
    await test('IMG-MISSING', 'missing OCR host blocks images even with fail-open settings', async () => {
      await setEngine('api'); await setNative({hostName:'com.aidlp.missing'});
      await resetPage(); await attachFile('screenshot.png');
      await waitPill(/Upload blocked/,30000); await noChipFor('screenshot.png',500);
      await setNative({hostName:HOST_NAME});
    });
    await setEngine('native');
    for (const [id, mode, re] of [['NAT-11', 'label', /\[PAN\]/], ['NAT-12', 'hash', /\[PAN:[0-9a-f]+\]/], ['NAT-13', 'remove', /PAN: \s*\n/]]) {
      await test(id, `redaction mode "${mode}"`, async () => {
        await setNative({ mode }); await sleep(300);
        await resetPage(); await attachFile('customer-pii.txt');
        const c = await waitChip('customer-pii.txt', 60000);
        expect(re.test(c.head) && !c.head.includes('ABCPE1234F'), `content: ${c.head.split('\n')[1]}`);
        return c.head.split('\n')[1];
      });
    }
    await setNative({ mode: 'mask' });
    await test('NAT-14', '"block the upload" → nothing attached', async () => {
      await setOnSensitive('block'); await sleep(300);
      await resetPage(); await attachFile('customer-pii.txt');
      const p = await waitPill(/Upload blocked/, 60000);
      await noChipFor('customer-pii.txt', 1500);
      return p;
    });
    await test('NAT-15', '"upload the original and warn me" → original attached', async () => {
      await setOnSensitive('warn'); await sleep(300);
      await resetPage(); await attachFile('customer-pii.txt');
      const c = await waitChip('customer-pii.txt', 60000);
      expect(c.head.includes('ABCPE1234F'), 'the original was not used');
      return lastPill();
    });
    await setOnSensitive('sanitize');

    // ------------------------------------------------- server policy toggle
    await section('Policy from the server');
    await test('POL-01', 'switch Tax identifiers off on the server → PAN goes through', async () => {
      const r = await fetch(`${SERVER}/api/policies/pol-tax-id`, { method: 'PATCH',
        headers: { 'content-type': 'application/json', 'x-aidlp-admin-token': await serverAdminToken() }, body: JSON.stringify({ status: 'inactive' }) });
      await step('Server: PATCH /api/policies/pol-tax-id → inactive (what an admin toggle does)');
      expect(r.ok, `PATCH failed: HTTP ${r.status}`);
      polToggled = true;
      await openHarness(); await resetPage();
      watchingPrompts = true;
      await typePrompt('my PAN is ABCPE1234F please check');
      await pressEnter();
      const s = await sentCount(1);
      watchingPrompts = false;
      expect(s[0].text.includes('ABCPE1234F'), `sent "${s[0].text}"`);
    });
    await test('POL-02', 'switch it back on → PAN removed again', async () => {
      const r = await fetch(`${SERVER}/api/policies/pol-tax-id`, { method: 'PATCH',
        headers: { 'content-type': 'application/json', 'x-aidlp-admin-token': await serverAdminToken() }, body: JSON.stringify({ status: 'active' }) });
      await step('Server: PATCH /api/policies/pol-tax-id → active');
      expect(r.ok, `PATCH failed: HTTP ${r.status}`);
      polToggled = false;
      await openHarness(); await resetPage();
      watchingPrompts = true;
      await typePrompt('my PAN is ABCPE1234F please check');
      await pressEnter();
      await waitPill(/Not sent/);
      watchingPrompts = false;
      expect(!(await composer()).includes('ABCPE1234F'), 'PAN still in the box');
    });
    await setNative({ hostName: LLM_HOST_NAME });
    await test('POL-LLM-01', 'admin login + custom Ollama policy enforces [CODENAME_xxxxxx]', async () => {
      await step('Admin logging in via POST /api/admin/login');
      const loginRes = await fetch(`${SERVER}/api/admin/login`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ username: 'admin', password: process.env.AIDLP_ADMIN_PASS || '' })
      });
      const loginJson = await loginRes.json();
      expect(loginRes.ok && loginJson.token, `Admin login failed: ${JSON.stringify(loginJson)}`);
      adminToken = loginJson.token;

      await step('Creating custom Ollama policy (ProjectCodename)');
      const createRes = await fetch(`${SERVER}/api/policies`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'x-aidlp-admin-token': adminToken },
        body: JSON.stringify({
          name: 'Custom Project Codenames (E2E)',
          detectors: ['ProjectCodename'],
          placeholder: 'CODENAME',
          action: 'replace',
          override: 'justify',
          status: 'active',
          llmPrompt: 'Confidential project codenames like Project Orion.',
          llmExamples: [{ text: 'Ship Project Orion next week.', value: 'Project Orion' }]
        })
      });
      const createJson = await createRes.json();
      expect(createRes.ok && createJson.policy && createJson.policy.id,
        `Policy create failed: ${JSON.stringify(createJson)}`);
      customPolId = createJson.policy.id;

      await openHarness(); await resetPage();
      watchingPrompts = true;
      await typePrompt('Prepare the rollout plan for Project Orion today.');
      await pressEnter();
      const held = await waitPill(/Not sent/);
      watchingPrompts = false;
      const cleaned = await composer();
      expect(!cleaned.includes('Project Orion') && cleaned.includes('[CODENAME_'),
        `expected [CODENAME_xxxxxx] token, got "${cleaned}"`);
      await pressEnter();
      const s = await sentCount(1, 20000);
      expect(s[0].text === cleaned && !s[0].text.includes('Project Orion'), `sent "${s[0].text}"`);

      await fetch(`${SERVER}/api/policies/${encodeURIComponent(customPolId)}`, {
        method: 'DELETE',
        headers: { 'x-aidlp-admin-token': adminToken }
      });
      customPolId = null;
      return `${held}; sent "${s[0].text}"`;
    });
    await setNative({ hostName: HOST_NAME });

    // ------------------------------------------------------- failure modes
    await section('Failure modes (fail closed for prompts)');
    await test('FAIL-01', 'DLP server unreachable → prompts are still scanned locally', async () => {
      await step('Popup setting: DLP server = http://127.0.0.1:3999 (nothing listens there)');
      await store({ aidlp_api_base: 'http://127.0.0.1:3999' });
      await openHarness(); await resetPage();
      watchingPrompts = true;
      await typePrompt('my PAN is ABCPE1234F please check');
      await pressEnter();
      await waitPill(/Not sent/);
      watchingPrompts = false;
      expect(!(await composer()).includes('ABCPE1234F'), 'PAN still in the box');
    });
    await test('FAIL-02', 'DLP server unreachable, server engine → file goes in unscanned', async () => {
      await setEngine('api'); await sleep(300);
      await resetPage(); await attachFile('clean-notes.txt');
      await waitChip('clean-notes.txt', 60000);
      return lastPill();
    });
    await store({ aidlp_api_base: SERVER });
    await test('FAIL-04', 'native host missing → prompt is held, not sent (fail closed)', async () => {
      await setNative({ hostName: 'com.aidlp.missing' });
      await openHarness(); await resetPage();
      watchingPrompts = true;
      await typePrompt('my PAN is ABCPE1234F please check');
      await pressEnter();
      await waitPill(/Not sent — could not scan/, 20000);
      await sleep(2000);
      const s = await sent();
      watchingPrompts = false;
      expect(s.length === 0, `a failed scan sent the prompt: ${JSON.stringify(s.map((m) => m.text))}`);
      expect((await composer()).includes('ABCPE1234F'), 'the prompt should stay in the box as typed');
      return lastPill();
    });
    await setNative({});

    // ------------------------------------------------------------ audit log
    await section('Audit log');
    await test('AUD-04', 'with the audit key set, events reach the server audit log', async () => {
      expect(AUDIT_KEY, 'set AIDLP_E2E_AUDIT_KEY (or AIDLP_INGEST_TOKEN) to the server\'s AIDLP_INGEST_TOKEN to run this case');
      const login = await fetch(`${SERVER}/api/admin/login`, {
        method: 'POST', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ username: 'admin', password: process.env.AIDLP_ADMIN_PASS || '' })
      }).then((r) => r.json());
      expect(login && login.token, `admin login failed: ${JSON.stringify(login)}`);
      const h = await fetch(`${SERVER}/api/history?limit=500`, {
        headers: { 'x-aidlp-admin-token': login.token }
      }).then((r) => r.json());
      const events = h.events || h.items || h.entries || [];
      expect(h.total > 0 || events.length > 0, 'the server audit log is empty: is the audit key right?');
      return `${h.total !== undefined ? h.total : events.length} events in the server audit log`;
    });

    // ------------------------------------------------------------- privacy
    await section('Privacy');
    await test('PRIV-04', 'no network request carried prompt text', async () => {
      const leaks = requests.filter((r) => r.prompts && SECRETS.some((s) => r.body.includes(s) || decodeURIComponent(r.url).includes(s)));
      expect(!leaks.length, `leaked to: ${leaks.map((l) => l.url).join(', ')}`);
      return `${requests.filter((r) => r.prompts).length} requests checked`;
    });
    await test('PRIV-03', 'extension history holds counts, not values', async () => {
      const h = JSON.stringify((await readStore(['aidlp_history'])).aidlp_history || []);
      expect(!SECRETS.some((s) => h.includes(s)), 'a matched value is in the history');
      return `${JSON.parse(h).length} entries`;
    });
    await test('PRIV-02', 'server history holds counts, not values', async () => {
      // The server log is admin-only. Sign in here rather than reuse the
      // POL-LLM-01 session, so this case stands on its own.
      const login = await fetch(`${SERVER}/api/admin/login`, {
        method: 'POST', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ username: 'admin', password: process.env.AIDLP_ADMIN_PASS || '' })
      }).then((r) => r.json());
      expect(login && login.token, `admin login failed: ${JSON.stringify(login)}`);
      const h = await fetch(`${SERVER}/api/history?includeClean=1&limit=500`, {
        headers: { 'x-aidlp-admin-token': login.token }
      }).then((r) => r.text());
      expect(!SECRETS.some((s) => h.includes(s)), 'a matched value is in the server history');
      return `${JSON.parse(h).total} entries`;
    });
    await test('PRIV-01', 'host log has no prompt text or values', async () => {
      const chunks = HOST_LOGS.filter((file) => fs.existsSync(file)).map((file) => {
        const start = hostLogStarts.get(file) || 0;
        const fd = fs.openSync(file, 'r');
        const len = Math.max(0, fs.statSync(file).size - start);
        const buf = Buffer.alloc(len);
        fs.readSync(fd, buf, 0, buf.length, start); fs.closeSync(fd);
        return { file, text: buf.toString('utf8') };
      });
      expect(chunks.length > 0, 'no native-host log was available');
      expect(chunks.every(({ text }) => !SECRETS.some((s) => text.includes(s))),
        'a prompt value is in a native-host log');
      const lines = chunks.reduce((n, { text }) => n + text.split('\n').length - 1, 0);
      return `${lines} new log lines checked across ${chunks.length} host log(s)`;
    });

    // Open the console so the history is on screen at the end.
    await openHarness();
    await page.evaluate(() => {
      const root = document.getElementById('__aidlp_console__').shadowRoot;
      const logo = root && root.querySelector('button');
      if (logo) logo.click();
    }).catch(() => {});
  } finally {
    if (polToggled) {
      await fetch(`${SERVER}/api/policies/pol-tax-id`, { method: 'PATCH',
        headers: { 'content-type': 'application/json', 'x-aidlp-admin-token': await serverAdminToken() }, body: JSON.stringify({ status: 'active' }) }).catch(() => {});
    }
    if (customPolId && adminToken) {
      await fetch(`${SERVER}/api/policies/${encodeURIComponent(customPolId)}`, { method: 'DELETE',
        headers: { 'x-aidlp-admin-token': adminToken } }).catch(() => {});
    }
    // Remove what the server-engine cases saved in uploads/.
    const uploads = path.join(DEV, 'ai-dlp-server', 'uploads');
    try {
      for (const f of fs.readdirSync(uploads)) {
        const m = /^\d+-(clean-notes\.txt|customer-pii\.txt|app-script\.js)$/.exec(f);
        if (m && Date.now() - fs.statSync(path.join(uploads, f)).mtimeMs < 30 * 60 * 1000) fs.unlinkSync(path.join(uploads, f));
      }
    } catch (_) { /* nothing uploaded */ }

    ollama.stop();
    console.log(`\n${pass} passed, ${fail} failed (LLM: ${ollama.label})`);
    await panel('summary', `${pass} passed, ${fail} failed — finished (LLM: ${OLLAMA_MODE})`);
    if (CLOSE) {
      await browser.close();
    } else {
      console.log('Chrome stays open for you to look around. Close its window to end the run.');
      await new Promise((r) => browser.once('disconnected', r));
    }
    harness.close();
    // Chrome can hold the profile for a moment after its window closes.
    for (let i = 0; i < 10; i++) {
      try { fs.rmSync(profile, { recursive: true, force: true }); break; } catch (_) { await sleep(1000); }
    }
    process.exitCode = fail ? 1 : 0;
  }
}

main().catch((e) => { console.error(e); process.exit(2); });
