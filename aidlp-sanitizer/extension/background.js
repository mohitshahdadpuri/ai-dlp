/**
 * Service worker — the sanitize engine.
 *
 * Holds the single native-messaging port to the local sanitizer host and runs the
 * whole round-trip (upload the file → host redacts in-process → stream the
 * cleaned file back → save it), so closing the popup never aborts a job.
 *
 * Byte hand-off uses IndexedDB because chrome.runtime messaging is JSON-only:
 *   - upload:   the popup writes the picked File to IDB; the worker reads it
 *   - download: the worker assembles the returned Blob, stashes it in IDB, and
 *               an offscreen document mints an object URL (workers lack
 *               URL.createObjectURL) that chrome.downloads then saves.
 *
 * All port use is serialized on one promise chain so jobs never interleave on
 * the shared stdio pipe.
 */

const HOST = 'com.aidlp.regex_ocr';
const UPLOAD_CHUNK = 4 * 1024 * 1024; // extension->host allows up to 4 GB/msg
const DB_NAME = 'aidlp-sanitizer';
const STORE_UP = 'uploads';
const STORE_DOWN = 'downloads';

let port = null;
let activeHandlers = null;
let onPortError = null;
const jobs = new Map();
let chain = Promise.resolve();

restoreJobs();

async function restoreJobs() {
  try {
    const { jobs: saved } = await chrome.storage.session.get('jobs');
    for (const j of saved || []) {
      if (['queued', 'uploading', 'sanitizing', 'receiving', 'saving'].includes(j.phase)) {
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

    case 'getJobs':
      sendResponse({ jobs: [...jobs.values()].map(pub) });
      return false;

    case 'startSanitize': {
      const job = {
        id: msg.jobId,
        name: msg.name,
        size: msg.size,
        mode: msg.mode || 'mask',
        includeKeywords: !!msg.includeKeywords,
        onUnsupported: msg.onUnsupported || 'fail',
        transferred: 0,
        resultSize: 0,
        received: 0,
        redactions: null,
        note: '',
        phase: 'queued',
      };
      jobs.set(job.id, job);
      persist();
      queueJob(job);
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

function waitFor(p, id, type) {
  return new Promise((resolve, reject) => {
    activeHandlers = {
      onMessage(m) {
        if (m.id !== id) return;
        if (m.type === type) resolve(m);
        else if (m.type === 'error') reject(new Error(m.message || 'host error'));
      },
    };
  });
}

// --------------------------------------------------------------------------
// Config
// --------------------------------------------------------------------------

function getConfig() {
  return serial(async (p) => {
    const id = `cfg${Date.now()}`;
    const send = { type: 'config', id };
    const wait = waitFor(p, id, 'config');
    p.postMessage(send);
    const r = await wait;
    return { maxSizeBytes: r.maxSizeBytes, modes: r.modes || ['mask', 'label', 'hash', 'remove'] };
  });
}

// --------------------------------------------------------------------------
// The sanitize round-trip
// --------------------------------------------------------------------------

function queueJob(job) {
  serial((p) => runSanitize(p, job))
    .then(() => finishJob(job, 'done'))
    .catch((e) => finishJob(job, 'error', e.message));
}

async function runSanitize(p, job) {
  const file = await idbGet(STORE_UP, job.id);
  if (!file) throw new Error('upload data missing from IndexedDB');

  // 1) upload the file
  job.phase = 'uploading';
  progress(job);
  const readyWait = waitFor(p, job.id, 'upload_ready');
  p.postMessage({
    type: 'upload_begin',
    id: job.id,
    name: job.name,
    size: job.size,
    mode: job.mode,
    includeKeywords: job.includeKeywords,
    onUnsupported: job.onUnsupported,
  });
  await readyWait;

  let offset = 0;
  while (offset < job.size) {
    const slice = file.slice(offset, Math.min(offset + UPLOAD_CHUNK, job.size));
    const b64 = await blobToBase64(slice);
    activeHandlers = { onMessage() {} }; // chunks get no reply
    p.postMessage({ type: 'upload_chunk', id: job.id, data: b64 });
    offset += slice.size;
    job.transferred = offset;
    progress(job);
    await microYield();
  }

  // 2) tell the host we're done; it redacts, then streams the result back
  job.phase = 'sanitizing';
  progress(job);
  const begin = await sendAndWaitAfter(p, job.id, { type: 'upload_end', id: job.id }, 'result_begin');
  job.resultSize = begin.size || 0;
  job.redactions = begin.redactions ?? null;
  job.note = begin.note || '';

  // 3) collect the streamed result
  job.phase = 'receiving';
  progress(job);
  const parts = [];
  await new Promise((resolve, reject) => {
    activeHandlers = {
      onMessage(m) {
        if (m.id !== job.id) return;
        if (m.type === 'result_chunk') {
          const bytes = base64ToBytes(m.data);
          parts.push(bytes);
          job.received += bytes.length;
          progress(job);
        } else if (m.type === 'result_end') {
          resolve();
        } else if (m.type === 'error') {
          reject(new Error(m.message || 'host error'));
        }
      },
    };
  });

  // 4) save the sanitized file
  job.phase = 'saving';
  progress(job);
  const blob = new Blob(parts, { type: mimeForName(job.name) });
  await idbPut(STORE_DOWN, job.id, blob);
  const url = await offscreen({ cmd: 'make-url', key: job.id });
  try {
    await triggerDownload(url, `sanitized-${job.name}`);
  } finally {
    await offscreen({ cmd: 'revoke', url }).catch(() => {});
    await idbDelete(STORE_DOWN, job.id).catch(() => {});
    await maybeCloseOffscreen();
  }
  await idbDelete(STORE_UP, job.id).catch(() => {});
}

/** Post a message, then wait for a later reply of `type` (used for upload_end -> result_begin). */
function sendAndWaitAfter(p, id, message, type) {
  const wait = waitFor(p, id, type);
  p.postMessage(message);
  return wait;
}

function finishJob(job, phase, error) {
  job.phase = phase;
  if (error) job.error = error;
  progress(job);
}

// --------------------------------------------------------------------------
// Offscreen (mint/revoke object URLs for saving)
// --------------------------------------------------------------------------

async function ensureOffscreen() {
  if (!(await chrome.offscreen.hasDocument())) {
    await chrome.offscreen.createDocument({
      url: 'offscreen.html',
      reasons: ['BLOBS'],
      justification: 'Create object URLs to save sanitized files (workers lack URL.createObjectURL).',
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
  const busy = [...jobs.values()].some((j) => j.phase === 'saving');
  if (!busy && (await chrome.offscreen.hasDocument())) {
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
    name: job.name,
    size: job.size,
    mode: job.mode,
    transferred: job.transferred,
    resultSize: job.resultSize,
    received: job.received,
    redactions: job.redactions,
    note: job.note,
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
// base64 (btoa/atob exist in workers)
// --------------------------------------------------------------------------

// Map a filename to a MIME type. A typeless Blob makes chrome.downloads sniff the
// bytes and "correct" the extension (that's why everything was saving as .txt);
// an explicit type — or octet-stream — makes it keep the filename we pass.
function mimeForName(name) {
  const ext = (name.split('.').pop() || '').toLowerCase();
  const map = {
    pdf: 'application/pdf',
    txt: 'text/plain', csv: 'text/csv', tsv: 'text/tab-separated-values',
    json: 'application/json', xml: 'application/xml',
    html: 'text/html', htm: 'text/html', md: 'text/markdown',
    yaml: 'text/yaml', yml: 'text/yaml', sql: 'application/sql',
    zip: 'application/zip',
    docx: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    xlsx: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
    pptx: 'application/vnd.openxmlformats-officedocument.presentationml.presentation',
    odt: 'application/vnd.oasis.opendocument.text',
    ods: 'application/vnd.oasis.opendocument.spreadsheet',
    odp: 'application/vnd.oasis.opendocument.presentation',
  };
  return map[ext] || 'application/octet-stream';
}

function blobToBase64(blob) {
  // arrayBuffer + btoa avoids FileReader (not in workers) entirely.
  return blob.arrayBuffer().then((buf) => {
    const bytes = new Uint8Array(buf);
    let bin = '';
    const CH = 0x8000;
    for (let i = 0; i < bytes.length; i += CH) {
      bin += String.fromCharCode.apply(null, bytes.subarray(i, i + CH));
    }
    return btoa(bin);
  });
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
// IndexedDB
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
