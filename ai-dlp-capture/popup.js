/**
 * Toolbar popup — prompt scanning (local host), file engine, server, role.
 *
 * The popup is a separate context from the content scripts and cannot call into
 * policy.js or native.js. It reads and writes chrome.storage.local directly and
 * lets the storage listeners on the other side pick the change up; anything
 * needing the native port (a health check, a sanitize job) is a message to the
 * background worker, which owns the port.
 *
 * The keys below MUST stay in step with their owners — ROLE_KEY with policy.js,
 * API_BASE_KEY with background.js, ENGINE_KEY/NATIVE_KEY/POLICY_KEY with
 * native.js and policy.js. test/capture-test.js asserts the first two.
 */
'use strict';

const ROLE_KEY = 'aidlp_role';
const API_BASE_KEY = 'aidlp_api_base';
const INGEST_KEY = 'aidlp_ingest_token';
const ENGINE_KEY = 'aidlp_scan_engine';
const NATIVE_KEY = 'aidlp_native';
const POLICY_KEY = 'aidlp_policy';

const ROLES = ['employee', 'admin'];
const ENGINES = ['api', 'native'];
const MODES = ['mask', 'label', 'hash', 'remove'];
const ON_SENSITIVE = ['sanitize', 'block', 'warn'];

// Must match native.js — the popup is the writer, the worker the reader.
const DB_NAME = 'aidlp-native';
const STORE_UP = 'uploads';

const $ = (id) => document.getElementById(id);

const els = {
  msg: $('msg'),
  // this site
  sitehost: $('sitehost'), sitestatus: $('sitestatus'), sitehint: $('sitehint'),
  // server
  apibase: $('apibase'), basehint: $('basehint'), test: $('test'), reset: $('reset'),
  ingestkey: $('ingestkey'),
  // native
  box: $('nativebox'), status: $('nativestatus'), hint: $('nativehint'),
  hostname: $('hostname'), recheck: $('recheck'), copyid: $('copyid'),
  mode: $('mode'), onsensitive: $('onsensitive'),
  keywords: $('keywords'), passthrough: $('passthrough'),
  archivestrict: $('archivestrict'),
  // sanitize panel
  cap: $('cap'), file: $('file'), go: $('go'), clearjobs: $('clearjobs'), jobs: $('jobs'),
  // admin auth & policy restrictions
  adminbox: $('adminbox'), adminstatus: $('adminstatus'),
  adminloginview: $('adminloginview'), adminuser: $('adminuser'), adminpass: $('adminpass'),
  adminlogin: $('adminlogin'), admincontrols: $('admincontrols'), adminwho: $('adminwho'),
  adminlogout: $('adminlogout'), opendashboard: $('opendashboard'),
  polname: $('polname'), poldetector: $('poldetector'), polplaceholder: $('polplaceholder'),
  polaction: $('polaction'), polprompt: $('polprompt'), polexample: $('polexample'),
  poladd: $('poladd'), polfile: $('polfile'), polupload: $('polupload')
};

let msgTimer = null;
function say(text, tone) {
  els.msg.textContent = text;
  els.msg.className = `msg ${tone || ''}`;
  clearTimeout(msgTimer);
  if (text) msgTimer = setTimeout(() => { els.msg.textContent = ''; els.msg.className = 'msg'; }, 3200);
}

// Promise wrappers. chrome.storage's callback form is what the rest of this
// codebase uses, but every flow here is a sequence and reads better awaited.
const get = (keys) => new Promise((r) => chrome.storage.local.get(keys, (v) => r(v || {})));
const set = (obj) => new Promise((r) => chrome.storage.local.set(obj, () => r()));
const send = (msg) => new Promise((resolve) => {
  try {
    chrome.runtime.sendMessage(msg, (res) => {
      const err = chrome.runtime.lastError;      // reading it suppresses the console noise
      resolve(err ? { ok: false, error: err.message } : (res || { ok: false, error: 'no response' }));
    });
  } catch (error) {
    resolve({ ok: false, error: String(error) });
  }
});

// ===========================================================================
// Engine
// ===========================================================================

let engine = 'api';

function paintEngine() {
  document.querySelectorAll('.opt[data-engine]').forEach((el) =>
    el.classList.toggle('sel', el.dataset.engine === engine));
  const r = document.querySelector(`input[name=engine][value="${engine}"]`);
  if (r) r.checked = true;
  els.box.hidden = engine !== 'native';
}

async function applyEngine(next) {
  if (!ENGINES.includes(next) || next === engine) return;
  engine = next;
  await set({ [ENGINE_KEY]: engine });
  paintEngine();
  say(engine === 'native' ? 'Files scan on this device' : 'Files scan on the DLP server', 'ok');
  // The file panel was hidden until now, so its job list has never been
  // filled in — a job still running from an earlier open would be invisible.
  if (engine === 'native') await refreshJobs();
}

// ===========================================================================
// Local host settings
// ===========================================================================

const NATIVE_DEFAULTS = {
  hostName: 'com.aidlp.regex_ocr', mode: 'mask', includeKeywords: false,
  onUnsupported: 'fail', archiveUnsupported: 'skip'
};

let nativeOpts = { ...NATIVE_DEFAULTS };
let onSensitive = 'sanitize';
let maxSizeBytes = null;
let hostReady = false;

function paintNative() {
  els.hostname.value = nativeOpts.hostName;
  els.mode.value = nativeOpts.mode;
  els.keywords.checked = !!nativeOpts.includeKeywords;
  els.passthrough.checked = nativeOpts.onUnsupported === 'copy';
  els.archivestrict.checked = nativeOpts.archiveUnsupported === 'fail';
  els.onsensitive.value = onSensitive;
}

async function saveNativeOpts(patch) {
  nativeOpts = { ...nativeOpts, ...patch };
  await set({ [NATIVE_KEY]: nativeOpts });
}

/**
 * The upload gate's reaction to a finding lives in the shared policy object,
 * not in the native settings, because policy.js is what enforces it. Merging
 * rather than replacing `files` matters: the other keys in there (onInfected,
 * onUnscannable, blockedExtensions) are not ours to drop.
 */
async function saveOnSensitive(value) {
  if (!ON_SENSITIVE.includes(value)) return;
  onSensitive = value;
  const stored = (await get([POLICY_KEY]))[POLICY_KEY] || {};
  const files = { ...(stored.files || {}), onSensitive: value };
  await set({ [POLICY_KEY]: { ...stored, files } });
}

function setStatus(text, tone) {
  els.status.textContent = text;
  els.status.className = `pill ${tone}`;
}

/** Ask the worker to talk to the host. A reply at all proves it is installed. */
async function refreshNative(force) {
  setStatus('checking…', 'muted');
  els.hint.textContent = '';

  const res = await send({
    type: 'AI_DLP_NATIVE_STATUS', force: !!force, hostName: els.hostname.value.trim() || undefined
  });

  if (res && res.options) { nativeOpts = { ...nativeOpts, ...res.options }; paintNative(); }

  if (!res || !res.ok) {
    maxSizeBytes = null;
    hostReady = false;
    setStatus('not reachable', 'err');
    els.hint.textContent = (res && res.error) || 'the local host did not answer';
    els.cap.textContent = 'max —';
    onFilePicked();
    return;
  }

  maxSizeBytes = res.maxSizeBytes;
  hostReady = true;
  setStatus('connected', 'ok');
  els.hint.textContent = `${res.host} is answering on this device.`;
  els.cap.textContent = `max ${fmtSize(maxSizeBytes)}`;
  onFilePicked();
}

// ===========================================================================
// Standalone sanitize jobs
// ===========================================================================

const jobRows = new Map();

function onFilePicked() {
  const file = els.file.files[0];
  // An enabled button with no host behind it just queues a job that fails.
  if (!file || !hostReady) { els.go.disabled = true; return; }
  if (maxSizeBytes != null && file.size > maxSizeBytes) {
    els.go.disabled = true;
    say(`Too big: ${fmtSize(file.size)} > ${fmtSize(maxSizeBytes)}`, 'err');
    return;
  }
  els.go.disabled = false;
}

async function startSanitize() {
  const file = els.file.files[0];
  if (!file) return;
  if (maxSizeBytes != null && file.size > maxSizeBytes) {
    return say(`Too big: ${fmtSize(file.size)} > ${fmtSize(maxSizeBytes)}`, 'err');
  }

  const jobId = `j${Date.now()}${Math.random().toString(36).slice(2, 6)}`;
  els.go.disabled = true;
  say('Handing off…', '');

  try {
    // The File itself goes to IndexedDB rather than through sendMessage: the
    // worker owns the job from here and the popup is free to close.
    await idbPut(STORE_UP, jobId, file);
  } catch (error) {
    els.go.disabled = false;
    return say(`Could not stage the file: ${(error && error.message) || error}`, 'err');
  }

  const res = await send({
    type: 'AI_DLP_NATIVE_START_JOB',
    ticket: {
      jobId, name: file.name, size: file.size,
      mode: nativeOpts.mode,
      includeKeywords: !!nativeOpts.includeKeywords,
      onUnsupported: nativeOpts.onUnsupported,
      archiveUnsupported: nativeOpts.archiveUnsupported
    }
  });

  if (!res || !res.ok) {
    els.go.disabled = false;
    return say(`Could not start: ${(res && res.error) || 'unknown error'}`, 'err');
  }

  els.file.value = '';
  say('Queued — running in the background', 'ok');
}

async function refreshJobs() {
  const res = await send({ type: 'AI_DLP_NATIVE_JOBS' });
  els.jobs.innerHTML = '';
  jobRows.clear();

  const list = (res && res.jobs) || [];
  if (!list.length) {
    els.jobs.innerHTML = '<li class="empty">No jobs yet.</li>';
    return;
  }
  for (const job of list) renderJob(job);
}

function elapsed(ms) {
  const secs = Math.round((ms || 0) / 1000);
  return secs >= 60 ? `${Math.floor(secs / 60)}m ${secs % 60}s` : `${secs}s`;
}

function renderJob(job) {
  const empty = els.jobs.querySelector('.empty');
  if (empty) empty.remove();

  let row = jobRows.get(job.id);
  if (!row) {
    row = document.createElement('li');
    row.className = 'job';
    row.innerHTML =
      '<div class="top"><span class="name"></span><span class="pct"></span></div>' +
      '<div class="bar"><i></i></div><div class="sub"></div>';
    els.jobs.prepend(row);
    jobRows.set(job.id, row);
  }

  const name = row.querySelector('.name');
  name.textContent = job.name;
  name.title = job.name;

  let pct = 0;
  let sub = '';
  switch (job.phase) {
    case 'queued': sub = 'queued'; break;
    case 'uploading':
      pct = job.size ? Math.round((job.transferred / job.size) * 100) : 0;
      sub = `sending to the host — ${pct}%`;
      break;
    // No percentage is possible here — the host cannot say how far through a
    // file it is — so the clock stands in for one. A number that moves is the
    // difference between "slow" and "hung" to whoever is watching.
    case 'sanitizing': pct = 100; sub = `redacting… ${elapsed(job.elapsedMs)}`; break;
    case 'receiving':
      pct = job.resultSize ? Math.round((job.received / job.resultSize) * 100) : 0;
      sub = `receiving the clean copy — ${pct}%`;
      break;
    case 'saving': pct = 100; sub = 'saving…'; break;
    case 'done':
      pct = 100;
      sub = job.redactions != null
        ? `saved as ${job.savedAs} — ${job.redactions} redaction(s)`
        : `saved as ${job.savedAs}`;
      if (job.note) sub += ` · ${job.note}`;
      break;
    case 'error': sub = job.error || 'failed'; break;
  }

  row.querySelector('.bar > i').style.width = `${pct}%`;
  row.querySelector('.sub').textContent = sub;

  const pctEl = row.querySelector('.pct');
  if (job.phase === 'done') { pctEl.textContent = 'done'; pctEl.className = 'pct ok'; }
  else if (job.phase === 'error') { pctEl.textContent = 'failed'; pctEl.className = 'pct err'; }
  else { pctEl.textContent = `${pct}%`; pctEl.className = 'pct'; }
}

// ===========================================================================
// Role & Admin Authentication
// ===========================================================================

let adminSession = { authenticated: false, user: null };

function paintRole(role, showAdminPanel) {
  const showBox = role === 'admin' || !!showAdminPanel;
  document.querySelectorAll('.opt[data-opt]').forEach((el) =>
    el.classList.toggle('sel', el.dataset.opt === (showBox ? 'admin' : role)));
  if (!els.adminbox) return;
  els.adminbox.hidden = !showBox;
  if (!showBox) return;
  const authed = role === 'admin' && adminSession.authenticated;
  els.adminloginview.hidden = authed;
  els.admincontrols.hidden = !authed;
  els.adminstatus.textContent = authed ? 'signed in' : 'sign in required';
  els.adminstatus.className = `pill ${authed ? 'ok' : 'err'}`;
  if (authed && els.adminwho) {
    els.adminwho.textContent = `Signed in as ${adminSession.user || 'admin'}. Policies sync to Ollama and all endpoints.`;
  }
}

async function applyRole(role) {
  if (!ROLES.includes(role)) return;
  if (role === 'employee') {
    chrome.storage.local.set({ [ROLE_KEY]: 'employee' }, () => {
      if (chrome.runtime.lastError) return say(chrome.runtime.lastError.message, 'err');
      paintRole('employee', false);
      say('Employee mode on (read-only)', 'ok');
    });
    return;
  }

  // Selecting Admin opens the login check before elevating role in storage.
  const st = await send({ type: 'AI_DLP_ADMIN_STATUS' });
  if (st && st.ok && st.authenticated) {
    adminSession = { authenticated: true, user: st.user || 'admin' };
    chrome.storage.local.set({ [ROLE_KEY]: 'admin' }, () => {
      paintRole('admin', true);
      say('Admin mode on', 'ok');
    });
  } else {
    adminSession = { authenticated: false, user: null };
    paintRole('employee', true);
    say('Sign in to unlock Admin mode', '');
  }
}

async function submitAdminLogin() {
  const username = (els.adminuser && els.adminuser.value.trim()) || 'admin';
  const password = (els.adminpass && els.adminpass.value) || '';
  if (!password) return say('Enter admin password or token', 'err');
  els.adminlogin.disabled = true;
  say('Signing in…', '');
  const res = await send({ type: 'AI_DLP_ADMIN_LOGIN', creds: { username, password } });
  els.adminlogin.disabled = false;
  if (!res || !res.ok) {
    return say((res && res.error) || 'Admin sign in failed', 'err');
  }
  if (els.adminpass) els.adminpass.value = '';
  adminSession = { authenticated: true, user: res.user || username };
  const adminRadio = document.querySelector('input[name=role][value="admin"]');
  if (adminRadio) adminRadio.checked = true;
  paintRole('admin', true);
  say('Admin signed in', 'ok');
}

async function signOutAdmin() {
  await send({ type: 'AI_DLP_ADMIN_LOGOUT' });
  adminSession = { authenticated: false, user: null };
  const empRadio = document.querySelector('input[name=role][value="employee"]');
  if (empRadio) empRadio.checked = true;
  paintRole('employee', false);
  say('Signed out — Employee mode active', 'ok');
}

async function submitQuickPolicy() {
  const name = els.polname.value.trim();
  const det = els.poldetector.value.trim();
  const placeholder = els.polplaceholder.value.trim();
  const action = els.polaction.value;
  const llmPrompt = els.polprompt.value.trim();
  const rawEx = els.polexample.value.trim();
  if (!name || !det || !llmPrompt) {
    return say('Name, detector, and Ollama prompt are required', 'err');
  }
  const llmExamples = [];
  if (rawEx && rawEx.includes('|')) {
    const idx = rawEx.lastIndexOf('|');
    const text = rawEx.slice(0, idx).trim();
    const value = rawEx.slice(idx + 1).trim();
    if (text && value) llmExamples.push({ text, value });
  }
  els.poladd.disabled = true;
  say('Saving Ollama rule…', '');
  const res = await send({
    type: 'AI_DLP_POLICY_CREATE',
    policy: {
      name,
      detectors: [det],
      placeholder: placeholder || undefined,
      action,
      override: 'justify',
      status: 'active',
      llmPrompt,
      llmExamples
    }
  });
  els.poladd.disabled = false;
  if (!res || !res.ok) return say((res && res.error) || 'Could not save policy', 'err');
  els.polname.value = '';
  els.poldetector.value = '';
  els.polplaceholder.value = '';
  els.polprompt.value = '';
  els.polexample.value = '';
  say(`Added ${name} (v${res.version})`, 'ok');
}

async function submitPolicyFile() {
  const file = els.polfile && els.polfile.files && els.polfile.files[0];
  if (!file) return say('Pick a .json or .txt rules file first', 'err');
  const content = await file.text();
  let payload;
  if (file.name.toLowerCase().endsWith('.json') || content.trim().startsWith('[') || content.trim().startsWith('{')) {
    try {
      const parsed = JSON.parse(content);
      payload = Array.isArray(parsed) ? { policies: parsed } : parsed;
    } catch (err) {
      return say('Invalid JSON file: ' + err.message, 'err');
    }
  } else {
    payload = { text: content };
  }
  els.polupload.disabled = true;
  say('Uploading policy file…', '');
  const res = await send({ type: 'AI_DLP_POLICY_UPLOAD', payload });
  els.polupload.disabled = false;
  if (!res || !res.ok) return say((res && res.error) || 'Upload failed', 'err');
  els.polfile.value = '';
  say(`Uploaded ${res.imported} rule(s) (v${res.version})`, 'ok');
}

// ===========================================================================
// DLP server
// ===========================================================================

let compiledDefault = '';

// The same rule the service worker applies, so the field cannot accept a value
// the background will silently reject and fall back from.
function normaliseBase(value) {
  if (typeof value !== 'string' || !value.trim()) return null;
  try {
    const u = new URL(value.trim());
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
    return u.origin;
  } catch (_) {
    return null;
  }
}

function showBaseHint(isDefault) {
  els.basehint.textContent = isDefault
    ? `Using the built-in default (${compiledDefault}).`
    : `Overriding the built-in default (${compiledDefault}).`;
}

// ===========================================================================
// Wiring
// ===========================================================================

function wire() {
  // engine
  document.querySelectorAll('input[name=engine]').forEach((r) =>
    r.addEventListener('change', () => { if (r.checked) applyEngine(r.value); }));

  // role & admin controls
  document.querySelectorAll('input[name=role]').forEach((r) =>
    r.addEventListener('change', () => { if (r.checked) applyRole(r.value); }));
  if (els.adminlogin) els.adminlogin.addEventListener('click', submitAdminLogin);
  if (els.adminpass) els.adminpass.addEventListener('keydown', (e) => { if (e.key === 'Enter') submitAdminLogin(); });
  if (els.adminlogout) els.adminlogout.addEventListener('click', signOutAdmin);
  if (els.opendashboard) {
    els.opendashboard.addEventListener('click', () => {
      const base = normaliseBase(els.apibase.value) || compiledDefault;
      if (!base) return say('Set a valid server URL first', 'err');
      if (chrome.tabs && typeof chrome.tabs.create === 'function') {
        chrome.tabs.create({ url: `${base}/admin` });
      }
    });
  }
  if (els.poladd) els.poladd.addEventListener('click', submitQuickPolicy);
  if (els.polupload) els.polupload.addEventListener('click', submitPolicyFile);

  // native settings
  els.mode.addEventListener('change', () => {
    if (!MODES.includes(els.mode.value)) return;
    saveNativeOpts({ mode: els.mode.value }).then(() => say(`Mode: ${els.mode.value}`, 'ok'));
  });
  els.keywords.addEventListener('change', () =>
    saveNativeOpts({ includeKeywords: els.keywords.checked }));
  els.passthrough.addEventListener('change', () => {
    const copy = els.passthrough.checked;
    saveNativeOpts({ onUnsupported: copy ? 'copy' : 'fail' }).then(() => say(
      copy ? 'Unsupported files pass through unredacted' : 'Unsupported files are refused',
      copy ? 'err' : 'ok'
    ));
  });
  els.archivestrict.addEventListener('change', () => {
    const strict = els.archivestrict.checked;
    saveNativeOpts({ archiveUnsupported: strict ? 'fail' : 'skip' }).then(() => say(
      strict
        ? 'An archive with any unscannable entry will be refused'
        : 'Unscannable archive entries are skipped and listed',
      strict ? 'err' : 'ok'
    ));
  });
  els.onsensitive.addEventListener('change', () =>
    saveOnSensitive(els.onsensitive.value).then(() => say('Saved', 'ok')));

  // Committed on blur/Enter rather than per keystroke: a half-typed host name
  // would drop the worker's port on every character.
  const commitHost = () => {
    const next = els.hostname.value.trim() || NATIVE_DEFAULTS.hostName;
    els.hostname.value = next;
    if (next === nativeOpts.hostName) return;
    saveNativeOpts({ hostName: next }).then(() => refreshNative(true));
  };
  els.hostname.addEventListener('change', commitHost);
  els.hostname.addEventListener('blur', commitHost);

  els.recheck.addEventListener('click', () => refreshNative(true));

  els.copyid.addEventListener('click', async () => {
    const id = chrome.runtime.id;
    try {
      await navigator.clipboard.writeText(id);
      say(`Copied ${id} — register it with install-windows.ps1`, 'ok');
    } catch (_) {
      say(`Extension id: ${id}`, '');
    }
  });

  // sanitize panel
  els.file.addEventListener('change', onFilePicked);
  els.go.addEventListener('click', () => startSanitize());
  els.clearjobs.addEventListener('click', async () => {
    await send({ type: 'AI_DLP_NATIVE_CLEAR_JOBS' });
    await refreshJobs();
  });

  chrome.runtime.onMessage.addListener((msg) => {
    if (msg && msg.target === 'aidlp-popup' && msg.type === 'nativeJob') renderJob(msg.job);
  });

  // DLP server — debounced, and only ever stores a value that parses. A
  // malformed origin makes every scan fail in a way that looks like the server
  // is down.
  let baseTimer = null;
  els.apibase.addEventListener('input', () => {
    clearTimeout(baseTimer);
    const parsed = normaliseBase(els.apibase.value);
    els.apibase.classList.toggle('bad', els.apibase.value.trim() !== '' && !parsed);

    baseTimer = setTimeout(() => {
      if (!els.apibase.value.trim()) return;       // wait; they may still be typing
      if (!parsed) return say('Not a valid http(s) URL', 'err');
      set({ [API_BASE_KEY]: parsed }).then(() => {
        showBaseHint(parsed === compiledDefault);
        say(`Server set to ${parsed}`, 'ok');
      });
    }, 700);
  });

  els.test.addEventListener('click', async () => {
    const candidate = els.apibase.value.trim() || compiledDefault;
    els.test.disabled = true;
    say('Testing…', '');
    const res = await send({ type: 'AI_DLP_TEST_API_BASE', base: candidate });
    els.test.disabled = false;
    if (!res || !res.ok) return say(`Cannot reach it: ${(res && res.error) || 'unknown error'}`, 'err');
    // Worth surfacing: a reachable server with no scanner still lets files
    // through unscanned, which is not obvious from "connected".
    say(res.scanner === false ? 'Connected — but no virus scanner' : 'Connected', 'ok');
  });

  // Audit key: saved when the field loses focus or Enter is pressed. Empty
  // removes it, so history stays on this device only.
  if (els.ingestkey) {
    els.ingestkey.addEventListener('change', () => {
      const key = els.ingestkey.value.trim();
      if (!key) {
        chrome.storage.local.remove(INGEST_KEY, () => say('Audit key removed', 'ok'));
        return;
      }
      set({ [INGEST_KEY]: key }).then(() => say('Audit key saved', 'ok'));
    });
  }

  els.reset.addEventListener('click', () => {
    chrome.storage.local.remove(API_BASE_KEY, () => {
      els.apibase.value = compiledDefault;
      els.apibase.classList.remove('bad');
      showBaseHint(true);
      say('Reset to default', 'ok');
    });
  });
}

/**
 * Say whether the page behind the popup is actually gated.
 *
 * A DLP tool that is silently absent is worse than one that visibly refuses:
 * people calibrate what they paste to whether they believe they are covered.
 * The worker owns the answer because it is the thing that registers the
 * content scripts.
 */
async function showSiteCoverage() {
  let host = '';
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    host = tab && tab.url ? new URL(tab.url).hostname : '';
  } catch (_) { /* no tab, or a page whose URL we cannot read */ }

  if (!host) {
    els.sitehost.textContent = '—';
    els.sitestatus.textContent = 'n/a';
    els.sitestatus.className = 'pill muted';
    els.sitehint.textContent = 'Open a site to see whether it is covered.';
    return;
  }

  els.sitehost.textContent = host;

  let cov = null;
  try {
    cov = await chrome.runtime.sendMessage({ type: 'AI_DLP_COVERAGE', host });
  } catch (_) { /* worker asleep or restarting */ }

  if (cov && cov.covered) {
    els.sitestatus.textContent = 'protected';
    els.sitestatus.className = 'pill ok';
    els.sitehint.textContent = cov.source === 'policy'
      ? `Added by policy${cov.label ? ` as ${cov.label}` : ''}.`
      : 'Built-in adapter.';
  } else {
    els.sitestatus.textContent = 'not protected';
    els.sitestatus.className = 'pill err';
    els.sitehint.textContent =
      'Nothing is scanned on this site. Add it to the policy’s site list to cover it.';
  }
}

async function init() {
  wire();
  showSiteCoverage();

  const stored = await get([ROLE_KEY, ENGINE_KEY, NATIVE_KEY, POLICY_KEY, INGEST_KEY]);
  if (els.ingestkey && typeof stored[INGEST_KEY] === 'string') els.ingestkey.value = stored[INGEST_KEY];

  const role = ROLES.includes(stored[ROLE_KEY]) ? stored[ROLE_KEY] : 'employee';
  if (role === 'admin') {
    const st = await send({ type: 'AI_DLP_ADMIN_STATUS' });
    if (st && st.ok && st.authenticated) {
      adminSession = { authenticated: true, user: st.user || 'admin' };
      const roleRadio = document.querySelector('input[name=role][value="admin"]');
      if (roleRadio) roleRadio.checked = true;
      paintRole('admin', true);
    } else {
      await set({ [ROLE_KEY]: 'employee' });
      const empRadio = document.querySelector('input[name=role][value="employee"]');
      if (empRadio) empRadio.checked = true;
      paintRole('employee', false);
    }
  } else {
    const roleRadio = document.querySelector('input[name=role][value="employee"]');
    if (roleRadio) roleRadio.checked = true;
    paintRole('employee', false);
  }

  engine = ENGINES.includes(stored[ENGINE_KEY]) ? stored[ENGINE_KEY] : 'api';
  nativeOpts = { ...NATIVE_DEFAULTS, ...(stored[NATIVE_KEY] || {}) };
  const files = (stored[POLICY_KEY] && stored[POLICY_KEY].files) || {};
  onSensitive = ON_SENSITIVE.includes(files.onSensitive) ? files.onSensitive : 'sanitize';

  paintEngine();
  paintNative();

  const base = await send({ type: 'AI_DLP_GET_API_BASE' });
  if (base && base.ok) {
    compiledDefault = base.default;
    els.apibase.value = base.base;
    showBaseHint(base.isDefault);
  } else {
    els.basehint.textContent = 'Could not read the current server setting.';
  }

  // Every prompt is scanned by the local host, whichever engine handles
  // files, so its health is checked on every open.
  await refreshNative();
  if (engine === 'native') await refreshJobs();
}

// ===========================================================================
// Utils
// ===========================================================================

function fmtSize(bytes) {
  if (bytes == null) return '—';
  const units = ['B', 'KB', 'MB', 'GB'];
  let n = bytes;
  let u = 0;
  while (n >= 1024 && u < units.length - 1) { n /= 1024; u++; }
  return `${n >= 100 || u === 0 ? Math.round(n) : n.toFixed(1)} ${units[u]}`;
}

function idb() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, 1);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE_UP)) db.createObjectStore(STORE_UP);
      if (!db.objectStoreNames.contains('downloads')) db.createObjectStore('downloads');
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function idbPut(store, key, value) {
  const db = await idb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(store, 'readwrite');
    tx.objectStore(store).put(value, key);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}

init();
