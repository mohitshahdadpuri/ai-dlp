/**
 * Talks straight to the local Rust host over HTTP.
 *
 * The DLP repo routes every request through the background worker; here the
 * popup fetches directly. That is deliberate for a file-exchange sample: a
 * 500 MB upload streamed as a File body never has to be base64-encoded and
 * shuffled through the runtime message channel. The host is localhost only and
 * declared in host_permissions, so the request is scoped and CORS-clean.
 */

const els = {
  status: document.getElementById('status'),
  host: document.getElementById('host'),
  port: document.getElementById('port'),
  reconnect: document.getElementById('reconnect'),
  cap: document.getElementById('cap'),
  file: document.getElementById('file'),
  upload: document.getElementById('upload'),
  progress: document.getElementById('progress'),
  bar: document.getElementById('bar'),
  refresh: document.getElementById('refresh'),
  files: document.getElementById('files'),
};

const DEFAULTS = { host: '127.0.0.1', port: 8765 };
let maxSizeBytes = null;

// --------------------------------------------------------------------------
// Wiring
// --------------------------------------------------------------------------

init();

async function init() {
  const saved = await chrome.storage.local.get(['host', 'port']);
  els.host.value = saved.host || DEFAULTS.host;
  els.port.value = saved.port || DEFAULTS.port;

  els.reconnect.addEventListener('click', connect);
  els.refresh.addEventListener('click', refreshFiles);
  els.file.addEventListener('change', onFilePicked);
  els.upload.addEventListener('click', doUpload);

  connect();
}

function base() {
  const host = (els.host.value || DEFAULTS.host).trim();
  const port = (els.port.value || DEFAULTS.port).toString().trim();
  return `http://${host}:${port}`;
}

// --------------------------------------------------------------------------
// Connect: read the cap the host enforces, then list files
// --------------------------------------------------------------------------

async function connect() {
  setStatus('connecting…', 'muted');
  await chrome.storage.local.set({ host: els.host.value.trim(), port: els.port.value.trim() });

  try {
    const res = await fetch(`${base()}/config`);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const cfg = await res.json();
    maxSizeBytes = cfg.maxSizeBytes;
    els.cap.textContent = `max ${fmtSize(maxSizeBytes)}`;
    setStatus('connected', 'ok');
    onFilePicked(); // re-validate any already-picked file against the new cap
    await refreshFiles();
  } catch (e) {
    maxSizeBytes = null;
    setStatus('offline', 'bad');
    els.cap.textContent = 'max —';
    els.files.innerHTML = '<li class="files__empty">host not reachable</li>';
    els.upload.disabled = true;
  }
}

// --------------------------------------------------------------------------
// Upload (XHR so we get a progress bar; fetch has no upload progress)
// --------------------------------------------------------------------------

function onFilePicked() {
  const file = els.file.files[0];
  if (!file) {
    els.upload.disabled = true;
    return;
  }
  if (maxSizeBytes != null && file.size > maxSizeBytes) {
    setStatus(`too big: ${fmtSize(file.size)} > ${fmtSize(maxSizeBytes)}`, 'bad');
    els.upload.disabled = true;
    return;
  }
  setStatus('ready', 'ok');
  els.upload.disabled = false;
}

function doUpload() {
  const file = els.file.files[0];
  if (!file) return;

  // Server enforces the cap authoritatively; this is the instant, friendly no.
  if (maxSizeBytes != null && file.size > maxSizeBytes) {
    setStatus(`too big: ${fmtSize(file.size)} > ${fmtSize(maxSizeBytes)}`, 'bad');
    return;
  }

  const url = `${base()}/upload?name=${encodeURIComponent(file.name)}`;
  const xhr = new XMLHttpRequest();
  xhr.open('POST', url);
  xhr.setRequestHeader('Content-Type', 'application/octet-stream');

  els.upload.disabled = true;
  els.progress.hidden = false;
  els.bar.style.width = '0%';
  setStatus(`uploading ${fmtSize(file.size)}…`, 'muted');

  xhr.upload.onprogress = (ev) => {
    if (ev.lengthComputable) {
      els.bar.style.width = `${Math.round((ev.loaded / ev.total) * 100)}%`;
    }
  };

  xhr.onload = () => {
    els.progress.hidden = true;
    els.upload.disabled = false;
    if (xhr.status >= 200 && xhr.status < 300) {
      setStatus(`sent ${file.name}`, 'ok');
      els.file.value = '';
      refreshFiles();
    } else if (xhr.status === 413) {
      setStatus('rejected: over the host cap', 'bad');
    } else {
      setStatus(`upload failed (HTTP ${xhr.status})`, 'bad');
    }
  };

  xhr.onerror = () => {
    els.progress.hidden = true;
    els.upload.disabled = false;
    setStatus('upload failed: host unreachable', 'bad');
  };

  // Streams the File directly — no in-memory base64 copy.
  xhr.send(file);
}

// --------------------------------------------------------------------------
// List + download
// --------------------------------------------------------------------------

async function refreshFiles() {
  try {
    const res = await fetch(`${base()}/files`);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const { files } = await res.json();
    renderFiles(files || []);
  } catch (e) {
    els.files.innerHTML = '<li class="files__empty">could not list files</li>';
  }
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
    dl.addEventListener('click', () => download(f.name));

    right.append(size, dl);
    li.append(name, right);
    els.files.append(li);
  }
}

function download(name) {
  // The host sends Content-Disposition: attachment, so a plain navigation
  // streams the file to disk without buffering it in the extension.
  const url = `${base()}/download?name=${encodeURIComponent(name)}`;
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setStatus(`downloading ${name}`, 'muted');
}

// --------------------------------------------------------------------------
// Utils
// --------------------------------------------------------------------------

function setStatus(text, kind) {
  els.status.textContent = text;
  els.status.className = `status status--${kind}`;
}

function fmtSize(bytes) {
  if (bytes == null) return '—';
  const units = ['B', 'KB', 'MB', 'GB'];
  let n = bytes;
  let u = 0;
  while (n >= 1024 && u < units.length - 1) {
    n /= 1024;
    u++;
  }
  return `${n >= 100 || u === 0 ? Math.round(n) : n.toFixed(1)} ${units[u]}`;
}
