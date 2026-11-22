/**
 * Popup — thin UI over the worker.
 *
 * Sanitize: write the picked File to IndexedDB, then hand the worker a ticket.
 * The popup can then close; the worker finishes upload -> redact -> save.
 * Progress arrives as broadcasts; on open we re-sync the job list so an in-flight
 * job from a previous open is still visible.
 */

const DB_NAME = 'aidlp-sanitizer';
const STORE_UP = 'uploads';

const els = {
  status: document.getElementById('status'),
  reconnect: document.getElementById('reconnect'),
  cap: document.getElementById('cap'),
  file: document.getElementById('file'),
  mode: document.getElementById('mode'),
  includeKeywords: document.getElementById('includeKeywords'),
  passThrough: document.getElementById('passThrough'),
  go: document.getElementById('go'),
  clear: document.getElementById('clear'),
  jobs: document.getElementById('jobs'),
};

let maxSizeBytes = null;
const jobEls = new Map();

init();

function init() {
  els.reconnect.addEventListener('click', sync);
  els.file.addEventListener('change', onFilePicked);
  els.go.addEventListener('click', () => doSanitize().catch((e) => setStatus(e.message, 'bad')));
  els.clear.addEventListener('click', async () => {
    await send({ cmd: 'clearDone' });
    jobEls.clear();
    await refreshJobs();
  });

  chrome.runtime.onMessage.addListener((msg) => {
    if (msg && msg.target === 'popup' && msg.type === 'progress') renderJob(msg.job);
  });

  sync();
}

async function sync() {
  setStatus('connecting…', 'muted');
  await refreshJobs();
  try {
    const cfg = await send({ cmd: 'config' });
    if (cfg.error) throw new Error(cfg.error);
    maxSizeBytes = cfg.maxSizeBytes;
    els.cap.textContent = `max ${fmtSize(maxSizeBytes)}`;
    setStatus('connected', 'ok');
    onFilePicked();
  } catch (e) {
    setStatus(`host error: ${e.message}`, 'bad');
    els.cap.textContent = 'max —';
  }
}

function onFilePicked() {
  const file = els.file.files[0];
  if (!file) return void (els.go.disabled = true);
  if (maxSizeBytes != null && file.size > maxSizeBytes) {
    setStatus(`too big: ${fmtSize(file.size)} > ${fmtSize(maxSizeBytes)}`, 'bad');
    els.go.disabled = true;
    return;
  }
  setStatus('ready', 'ok');
  els.go.disabled = false;
}

async function doSanitize() {
  const file = els.file.files[0];
  if (!file) return;
  if (maxSizeBytes != null && file.size > maxSizeBytes) {
    setStatus(`too big: ${fmtSize(file.size)} > ${fmtSize(maxSizeBytes)}`, 'bad');
    return;
  }

  const jobId = `j${Date.now()}${Math.random().toString(36).slice(2, 6)}`;
  setStatus('handing off…', 'muted');
  await idbPut(STORE_UP, jobId, file); // store the File itself (no base64 copy)
  await send({
    cmd: 'startSanitize',
    jobId,
    name: file.name,
    size: file.size,
    mode: els.mode.value,
    includeKeywords: els.includeKeywords.checked,
    onUnsupported: els.passThrough && els.passThrough.checked ? 'copy' : 'fail',
  });

  els.file.value = '';
  els.go.disabled = true;
  setStatus('queued — running in background', 'ok');
}

// --------------------------------------------------------------------------
// Jobs panel
// --------------------------------------------------------------------------

async function refreshJobs() {
  const res = await send({ cmd: 'getJobs' }).catch(() => ({ jobs: [] }));
  els.jobs.innerHTML = '';
  jobEls.clear();
  const list = (res && res.jobs) || [];
  if (!list.length) {
    els.jobs.innerHTML = '<li class="files__empty">none</li>';
    return;
  }
  for (const job of list) renderJob(job);
}

function renderJob(job) {
  const empty = els.jobs.querySelector('.files__empty');
  if (empty) empty.remove();

  let row = jobEls.get(job.id);
  if (!row) {
    row = document.createElement('li');
    row.className = 'job';
    row.innerHTML = `
      <div class="job__top">
        <span class="job__name"></span>
        <span class="job__pct"></span>
      </div>
      <div class="progress"><div class="progress__bar"></div></div>
      <div class="job__sub"></div>`;
    els.jobs.append(row);
    jobEls.set(job.id, row);
  }

  const nameEl = row.querySelector('.job__name');
  nameEl.textContent = job.name;
  nameEl.title = job.name;

  const bar = row.querySelector('.progress__bar');
  const pctEl = row.querySelector('.job__pct');
  const sub = row.querySelector('.job__sub');

  let pct = 0;
  let subText = '';

  switch (job.phase) {
    case 'queued':
      subText = 'queued';
      break;
    case 'uploading':
      pct = job.size ? Math.round((job.transferred / job.size) * 100) : 0;
      subText = `uploading ${pct}%`;
      break;
    case 'sanitizing':
      pct = 100;
      subText = 'sanitizing on host…';
      break;
    case 'receiving':
      pct = job.resultSize ? Math.round((job.received / job.resultSize) * 100) : 0;
      subText = `receiving ${pct}%`;
      break;
    case 'saving':
      pct = 100;
      subText = 'saving…';
      break;
    case 'done':
      pct = 100;
      subText =
        job.redactions != null
          ? `saved as sanitized-${job.name} — ${job.redactions} redaction(s)`
          : `saved as sanitized-${job.name}`;
      break;
    case 'error':
      subText = job.error || 'error';
      break;
  }

  bar.style.width = `${pct}%`;
  sub.textContent = subText;
  if (job.note && job.phase === 'done') sub.textContent += ` · ${job.note}`;

  if (job.phase === 'done') { pctEl.textContent = 'done'; pctEl.className = 'job__pct job__pct--ok'; }
  else if (job.phase === 'error') { pctEl.textContent = 'failed'; pctEl.className = 'job__pct job__pct--bad'; }
  else { pctEl.textContent = `${pct}%`; pctEl.className = 'job__pct'; }
}

// --------------------------------------------------------------------------
// Utils
// --------------------------------------------------------------------------

function send(payload) {
  return chrome.runtime.sendMessage({ target: 'sw', ...payload });
}

function setStatus(text, kind) {
  els.status.textContent = text;
  els.status.className = `status status--${kind}`;
}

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
