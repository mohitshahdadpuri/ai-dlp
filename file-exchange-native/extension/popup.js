/**
 * Popup — thin UI over the worker.
 *
 * Upload: write the picked File to IndexedDB, then hand the worker a ticket.
 * Once that's done the popup can close; the worker finishes the transfer.
 * Progress arrives as broadcasts from the worker; on open we re-sync the job
 * list so an in-flight transfer from a previous open is still visible.
 */

const DB_NAME = 'fx-exchange';
const STORE_UP = 'uploads';

const els = {
  status: document.getElementById('status'),
  reconnect: document.getElementById('reconnect'),
  cap: document.getElementById('cap'),
  file: document.getElementById('file'),
  upload: document.getElementById('upload'),
  clear: document.getElementById('clear'),
  jobs: document.getElementById('jobs'),
  refresh: document.getElementById('refresh'),
  files: document.getElementById('files'),
};

let maxSizeBytes = null;
const jobEls = new Map();

init();

function init() {
  els.reconnect.addEventListener('click', sync);
  els.refresh.addEventListener('click', () => listFiles().catch(() => {}));
  els.file.addEventListener('change', onFilePicked);
  els.upload.addEventListener('click', () => doUpload().catch((e) => setStatus(e.message, 'bad')));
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
    await listFiles();
  } catch (e) {
    setStatus(`host error: ${e.message}`, 'bad');
    els.cap.textContent = 'max —';
  }
}

// --------------------------------------------------------------------------
// Upload
// --------------------------------------------------------------------------

function onFilePicked() {
  const file = els.file.files[0];
  if (!file) return void (els.upload.disabled = true);
  if (maxSizeBytes != null && file.size > maxSizeBytes) {
    setStatus(`too big: ${fmtSize(file.size)} > ${fmtSize(maxSizeBytes)}`, 'bad');
    els.upload.disabled = true;
    return;
  }
  setStatus('ready', 'ok');
  els.upload.disabled = false;
}

async function doUpload() {
  const file = els.file.files[0];
  if (!file) return;
  if (maxSizeBytes != null && file.size > maxSizeBytes) {
    setStatus(`too big: ${fmtSize(file.size)} > ${fmtSize(maxSizeBytes)}`, 'bad');
    return;
  }

  const jobId = `u${Date.now()}${Math.random().toString(36).slice(2, 6)}`;
  setStatus('handing off…', 'muted');
  await idbPut(STORE_UP, jobId, file); // stores the File itself (no base64 copy)
  await send({ cmd: 'startUpload', jobId, name: file.name, size: file.size });

  els.file.value = '';
  els.upload.disabled = true;
  setStatus('queued — running in background', 'ok');
}

// --------------------------------------------------------------------------
// Files on host
// --------------------------------------------------------------------------

async function listFiles() {
  const res = await send({ cmd: 'list' });
  if (res.error) throw new Error(res.error);
  renderFiles(res.files || []);
}

function renderFiles(files) {
  els.files.innerHTML = '';
  if (!files.length) {
    els.files.innerHTML = '<li class="files__empty">no files on host</li>';
    return;
  }
  for (const f of files) {
    const li = document.createElement('li');
    li.className = 'file';

    const name = document.createElement('span');
    name.className = 'file__name';
    name.textContent = f.name;
    name.title = f.name;

    const right = document.createElement('span');
    right.className = 'row';

    const size = document.createElement('span');
    size.className = 'file__size';
    size.textContent = fmtSize(f.size);

    const dl = document.createElement('button');
    dl.className = 'btn btn--ghost btn--sm';
    dl.textContent = 'Download';
    dl.addEventListener('click', () => send({ cmd: 'startDownload', name: f.name }));

    right.append(size, dl);
    li.append(name, right);
    els.files.append(li);
  }
}

// --------------------------------------------------------------------------
// Transfers panel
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
        <span class="job__arrow"></span>
        <span class="job__name"></span>
        <span class="job__pct"></span>
      </div>
      <div class="progress"><div class="progress__bar"></div></div>`;
    els.jobs.append(row);
    jobEls.set(job.id, row);
  }

  const pct = job.size ? Math.round((job.transferred / job.size) * 100) : 0;
  row.querySelector('.job__arrow').textContent = job.kind === 'upload' ? '↑' : '↓';
  row.querySelector('.job__name').textContent = job.name;
  row.querySelector('.job__name').title = job.name;
  row.querySelector('.progress__bar').style.width = `${pct}%`;

  const pctEl = row.querySelector('.job__pct');
  if (job.phase === 'done') { pctEl.textContent = 'done'; pctEl.className = 'job__pct job__pct--ok'; }
  else if (job.phase === 'error') { pctEl.textContent = job.error || 'error'; pctEl.className = 'job__pct job__pct--bad'; }
  else if (job.phase === 'queued') { pctEl.textContent = 'queued'; pctEl.className = 'job__pct'; }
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

// IndexedDB (same DB the worker reads from)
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
