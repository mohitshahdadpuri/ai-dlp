/**
 * Service worker — the transfer engine.
 *
 * Holds the single native-messaging port and runs the chunked protocol, so a
 * transfer keeps going after the popup closes. The port's continuous message
 * traffic keeps the worker alive for the duration of a transfer (Chrome resets
 * the worker idle timer on port activity).
 *
 * Byte hand-off uses IndexedDB because chrome.runtime messaging is JSON-only:
 *   - upload:   popup writes the File to IDB; the worker reads it back here
 *   - download: the worker assembles a Blob, stashes it in IDB, and an offscreen
 *               document turns it into an object URL (the worker has no
 *               URL.createObjectURL) which chrome.downloads then saves.
 *
 * All port use is serialized through one promise chain so control calls
 * (config/list) and transfers never trample each other on the shared port.
 */

const HOST = 'com.example.file_exchange';
const UPLOAD_CHUNK = 4 * 1024 * 1024; // extension->host allows up to 4 GB/msg
const DB_NAME = 'fx-exchange';
const STORE_UP = 'uploads';
const STORE_DOWN = 'downloads';

let port = null;
let activeHandlers = null;      // { onMessage(msg), onError(err) } for the current port op
let onPortError = null;         // called if the port dies mid-op
const jobs = new Map();         // id -> job (includes transient fields like parts)
let chain = Promise.resolve();  // serializes all port operations

// --------------------------------------------------------------------------
// Startup: restore the jobs list for display; mark anything that was mid-flight
// as interrupted (we can't resume a transfer whose in-memory state is gone).
// --------------------------------------------------------------------------

restoreJobs();

async function restoreJobs() {
  try {
    const { jobs: saved } = await chrome.storage.session.get('jobs');
    for (const j of saved || []) {
      if (j.phase === 'active' || j.phase === 'queued') {
        j.phase = 'error';
        j.error = 'interrupted';
      }
      jobs.set(j.id, j);
    }
  } catch {}
}

// --------------------------------------------------------------------------
// Messages from the popup
// --------------------------------------------------------------------------

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (!msg || msg.target !== 'sw') return;

  switch (msg.cmd) {
    case 'config':
      getConfig().then(sendResponse).catch((e) => sendResponse({ error: e.message }));
      return true;

    case 'list':
      listFiles().then(sendResponse).catch((e) => sendResponse({ error: e.message }));
      return true;

    case 'getJobs':
      sendResponse({ jobs: [...jobs.values()].map(pub) });
      return false;

    case 'startUpload': {
      const job = { id: msg.jobId, kind: 'upload', name: msg.name, size: msg.size, transferred: 0, phase: 'queued' };
      jobs.set(job.id, job);
      persist();
      queueTransfer(job);
      sendResponse({ ok: true });
      return false;
    }

    case 'startDownload': {
      const id = `d${Date.now()}${Math.random().toString(36).slice(2, 6)}`;
      const job = { id, kind: 'download', name: msg.name, size: 0, transferred: 0, phase: 'queued' };
      jobs.set(id, job);
      persist();
      queueTransfer(job);
      sendResponse({ ok: true });
      return false;
    }

    case 'clearDone':
      for (const [id, j] of jobs) if (j.phase === 'done' || j.phase === 'error') jobs.delete(id);
      persist();
      sendResponse({ ok: true });
      return false;
  }
});

// --------------------------------------------------------------------------
// Native port (serialized access)
// --------------------------------------------------------------------------

function ensurePort() {
  if (port) return port;
  port = chrome.runtime.connectNative(HOST);
  port.onMessage.addListener((m) => activeHandlers && activeHandlers.onMessage(m));
  port.onDisconnect.addListener(() => {
    const err = chrome.runtime.lastError;
    port = null;
    if (onPortError) onPortError(new Error(err ? err.message : 'host disconnected'));
  });
  return port;
}

/** Run `task(port)` with exclusive use of the port; auto-rejects if it dies. */
function serial(task) {
  const run = chain.then(
    () =>
      new Promise((resolve, reject) => {
        onPortError = reject;
        Promise.resolve()
          .then(() => task(ensurePort()))
          .then(resolve, reject)
          .finally(() => {
            onPortError = null;
            activeHandlers = null;
          });
      })
  );
  chain = run.catch(() => {});
  return run;
}

/** Send one message and resolve with the first reply of `type` (same id). */
function sendAndWait(p, id, message, type) {
  return new Promise((resolve, reject) => {
    activeHandlers = {
      onMessage(m) {
        if (m.id !== id) return;
        if (m.type === type) resolve(m);
        else if (m.type === 'error') reject(new Error(m.message || 'host error'));
      },
    };
    p.postMessage({ ...message, id });
  });
}

// --------------------------------------------------------------------------
// Control ops
// --------------------------------------------------------------------------

function getConfig() {
  return serial(async (p) => {
    const id = `cfg${Date.now()}`;
    const r = await sendAndWait(p, id, { type: 'config' }, 'config');
    return { maxSizeBytes: r.maxSizeBytes, maxSizeMb: r.maxSizeMb, dir: r.dir };
  });
}

function listFiles() {
  return serial(async (p) => {
    const id = `ls${Date.now()}`;
    const r = await sendAndWait(p, id, { type: 'list' }, 'list');
    return { files: r.files || [] };
  });
}

// --------------------------------------------------------------------------
// Transfers
// --------------------------------------------------------------------------

function queueTransfer(job) {
  serial((p) => (job.kind === 'upload' ? runUpload(p, job) : runDownload(p, job)))
    .then(() => finishJob(job, 'done'))
    .catch((e) => finishJob(job, 'error', e.message));
}

async function runUpload(p, job) {
  job.phase = 'active';
  progress(job);

  const file = await idbGet(STORE_UP, job.id);
  if (!file) throw new Error('upload data missing from IndexedDB');

  await sendAndWait(p, job.id, { type: 'upload_begin', name: job.name, size: job.size }, 'upload_ready');

  let offset = 0;
  while (offset < job.size) {
    const slice = file.slice(offset, Math.min(offset + UPLOAD_CHUNK, job.size));
    const buf = await slice.arrayBuffer();
    // No reply per chunk — just stream them.
    activeHandlers = { onMessage() {} };
    p.postMessage({ type: 'upload_chunk', id: job.id, data: abToBase64(buf) });
    offset += slice.size;
    job.transferred = offset;
    progress(job);
    await microYield();
  }

  await sendAndWait(p, job.id, { type: 'upload_end' }, 'upload_ok');
  await idbDelete(STORE_UP, job.id);
}

async function runDownload(p, job) {
  job.phase = 'active';
  progress(job);

  const begin = await sendAndWait(p, job.id, { type: 'download_begin', name: job.name }, 'download_begin');
  job.size = begin.size || 0;
  progress(job);

  const parts = [];
  await new Promise((resolve, reject) => {
    activeHandlers = {
      onMessage(m) {
        if (m.id !== job.id) return;
        if (m.type === 'download_chunk') {
          const bytes = base64ToBytes(m.data);
          parts.push(bytes);
          job.transferred += bytes.length;
          progress(job);
        } else if (m.type === 'download_end') {
          resolve();
        } else if (m.type === 'error') {
          reject(new Error(m.message || 'host error'));
        }
      },
    };
  });

  // Hand the assembled blob to the offscreen doc (workers have no
  // createObjectURL), then let chrome.downloads save it.
  const blob = new Blob(parts);
  await idbPut(STORE_DOWN, job.id, blob);
  const url = await offscreen({ cmd: 'make-url', key: job.id });
  try {
    await triggerDownload(url, job.name);
  } finally {
    await offscreen({ cmd: 'revoke', url }).catch(() => {});
    await idbDelete(STORE_DOWN, job.id).catch(() => {});
    await maybeCloseOffscreen();
  }
}

function finishJob(job, phase, error) {
  job.phase = phase;
  if (error) job.error = error;
  job.parts = null;
  progress(job);
}

// --------------------------------------------------------------------------
// Offscreen document (only used to mint/revoke object URLs for downloads)
// --------------------------------------------------------------------------

async function ensureOffscreen() {
  const has = await chrome.offscreen.hasDocument();
  if (!has) {
    await chrome.offscreen.createDocument({
      url: 'offscreen.html',
      reasons: ['BLOBS'],
      justification: 'Create object URLs to save downloaded files (workers lack URL.createObjectURL).',
    });
  }
}

async function offscreen(message) {
  await ensureOffscreen();
  const res = await chrome.runtime.sendMessage({ target: 'offscreen', ...message });
  if (res && res.error) throw new Error(res.error);
  return res && res.url;
}

async function maybeCloseOffscreen() {
  const active = [...jobs.values()].some((j) => j.kind === 'download' && j.phase === 'active');
  if (!active && (await chrome.offscreen.hasDocument())) {
    await chrome.offscreen.closeDocument().catch(() => {});
  }
}

function triggerDownload(url, filename) {
  return new Promise((resolve, reject) => {
    chrome.downloads.download({ url, filename, saveAs: false }, (id) => {
      if (chrome.runtime.lastError) return reject(new Error(chrome.runtime.lastError.message));
      const onChanged = (delta) => {
        if (delta.id !== id || !delta.state) return;
        if (delta.state.current === 'complete') {
          chrome.downloads.onChanged.removeListener(onChanged);
          resolve();
        } else if (delta.state.current === 'interrupted') {
          chrome.downloads.onChanged.removeListener(onChanged);
          reject(new Error('download interrupted'));
        }
      };
      chrome.downloads.onChanged.addListener(onChanged);
    });
  });
}

// --------------------------------------------------------------------------
// Job state -> popup
// --------------------------------------------------------------------------

function pub(job) {
  return {
    id: job.id,
    kind: job.kind,
    name: job.name,
    size: job.size,
    transferred: job.transferred,
    phase: job.phase,
    error: job.error,
  };
}

function persist() {
  chrome.storage.session.set({ jobs: [...jobs.values()].map(pub) }).catch(() => {});
}

function progress(job) {
  persist();
  chrome.runtime.sendMessage({ target: 'popup', type: 'progress', job: pub(job) }).catch(() => {});
}

// --------------------------------------------------------------------------
// base64 (btoa/atob exist in workers; ArrayBuffer<->base64 by hand)
// --------------------------------------------------------------------------

function abToBase64(buf) {
  const bytes = new Uint8Array(buf);
  let bin = '';
  const CH = 0x8000;
  for (let i = 0; i < bytes.length; i += CH) {
    bin += String.fromCharCode.apply(null, bytes.subarray(i, i + CH));
  }
  return btoa(bin);
}

function base64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function microYield() {
  return new Promise((r) => setTimeout(r, 0));
}

// --------------------------------------------------------------------------
// IndexedDB helpers (shared across popup / worker / offscreen)
// --------------------------------------------------------------------------

function idb() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, 1);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE_UP)) db.createObjectStore(STORE_UP);
      if (!db.objectStoreNames.contains(STORE_DOWN)) db.createObjectStore(STORE_DOWN);
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function idbGet(store, key) {
  const db = await idb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(store, 'readonly');
    const r = tx.objectStore(store).get(key);
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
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

async function idbDelete(store, key) {
  const db = await idb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(store, 'readwrite');
    tx.objectStore(store).delete(key);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}
