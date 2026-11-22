// ---------------------------------------------------------------------------
// panel.js — talks to the native host, renders reports, saves them
// ---------------------------------------------------------------------------

'use strict';

const HOST_NAME = 'com.aidlp.dlp.scanner';

// Chrome caps extension -> host messages at 1 MB. Base64 inflates by 4/3, and
// the JSON envelope adds a little, so 192 KB of raw bytes per chunk lands at
// ~256 KB on the wire — comfortably clear of the ceiling.
const CHUNK_BYTES = 192 * 1024;

// Formats where a redacted copy is meaningful. Everything else (PDF, DOCX,
// images) would need the file rewritten, not string-replaced.
const TEXT_EXTENSIONS = new Set([
  'txt', 'csv', 'log', 'json', 'xml', 'html', 'htm', 'md', 'yaml', 'yml',
  'toml', 'sql', 'ini', 'config', 'eml', 'pem', 'crt', 'key'
]);

const el = (id) => document.getElementById(id);
const dom = {
  hostDot: el('hostDot'), hostText: el('hostText'),
  hostDetailsBtn: el('hostDetailsBtn'), envPanel: el('envPanel'),
  drop: el('drop'), picker: el('picker'),
  optClassify: el('optClassify'), optThreshold: el('optThreshold'), optMinConf: el('optMinConf'),
  queue: el('queue'), queueHead: el('queueHead'), queueCount: el('queueCount'), clearBtn: el('clearBtn'),
  detailEmpty: el('detailEmpty'), detailBody: el('detailBody')
};

let port = null;
let environment = null;
let nextId = 1;
const pending = new Map();     // message id -> { resolve, reject, onProgress }
const entries = [];            // everything scanned this session
let selectedId = null;
let scanning = false;

// ---------------------------------------------------------------------------
// Native port
// ---------------------------------------------------------------------------

function connect() {
  try {
    port = chrome.runtime.connectNative(HOST_NAME);
  } catch (err) {
    return setHostState('bad', `Cannot reach the scanner: ${err.message}`);
  }

  port.onMessage.addListener((message) => {
    if (message.type === 'hello') {
      environment = message.environment;
      return reportEnvironment();
    }

    const job = pending.get(message.id);
    if (!job) return;

    if (message.type === 'progress') return job.onProgress(message.message);
    if (message.type === 'result')   { pending.delete(message.id); return job.resolve(message.report); }
    if (message.type === 'error')    { pending.delete(message.id); return job.reject(new Error(message.message)); }
  });

  port.onDisconnect.addListener(() => {
    const why = chrome.runtime.lastError && chrome.runtime.lastError.message;
    port = null;

    // Every in-flight job dies with the port; say so rather than hanging.
    for (const [id, job] of pending) {
      job.reject(new Error(why || 'the scanner host disconnected'));
      pending.delete(id);
    }

    setHostState('bad', why
      ? `Scanner host not reachable — ${why}`
      : 'Scanner host disconnected');
  });

  port.postMessage({ type: 'hello' });
}

function setHostState(state, text) {
  dom.hostDot.className = `dot ${state}`;
  dom.hostText.textContent = text;
}

function reportEnvironment() {
  const problems = [];
  if (!environment.scannerFound)  problems.push('The scanner program is missing.');
  if (!environment.patternsFound) problems.push('patterns.json is missing.');
  if (!environment.modelsFound)   problems.push('The models folder is missing — every scan will fail, including plain text.');

  if (problems.length) {
    setHostState('warn', 'Scanner needs attention');
    dom.envPanel.hidden = false;
    dom.envPanel.innerHTML = '';

    const p = document.createElement('p');
    p.textContent = `${problems.join(' ')} Fix the paths in scanner.config.json next to the host, then reload this page.`;
    dom.envPanel.append(p);

    const dl = document.createElement('dl');
    for (const [term, value] of [
      ['Program', environment.scannerPath],
      ['Working folder', environment.scannerDir],
      ['Patterns', environment.patternsFile]
    ]) {
      const dt = document.createElement('dt'); dt.textContent = term;
      const dd = document.createElement('dd'); dd.textContent = value;
      dl.append(dt, dd);
    }
    dom.envPanel.append(dl);
    return;
  }

  setHostState('ok', 'Scanner ready');
  dom.hostDetailsBtn.hidden = false;
}

dom.hostDetailsBtn.addEventListener('click', () => {
  const open = !dom.envPanel.hidden;
  dom.envPanel.hidden = open;
  dom.hostDetailsBtn.textContent = open ? 'Details' : 'Hide details';
  if (open || !environment) return;

  dom.envPanel.innerHTML = '';
  dom.envPanel.style.background = 'var(--surface)';
  dom.envPanel.style.color = 'var(--ink-soft)';
  const dl = document.createElement('dl');
  for (const [term, value] of [
    ['Program', environment.scannerPath],
    ['Working folder', environment.scannerDir],
    ['Patterns', environment.patternsFile],
    ['Host', `v${environment.hostVersion} on Node ${environment.nodeVersion}`]
  ]) {
    const dt = document.createElement('dt'); dt.textContent = term;
    const dd = document.createElement('dd'); dd.textContent = value;
    dl.append(dt, dd);
  }
  dom.envPanel.append(dl);
});

// ---------------------------------------------------------------------------
// Sending a file
// ---------------------------------------------------------------------------

function toBase64(bytes) {
  // Chunked so a big buffer never blows the argument limit of fromCharCode.
  let binary = '';
  const STEP = 8192;
  for (let i = 0; i < bytes.length; i += STEP) {
    binary += String.fromCharCode.apply(null, bytes.subarray(i, i + STEP));
  }
  return btoa(binary);
}

function scanFile(file, options, onProgress) {
  if (!port) return Promise.reject(new Error('the scanner host is not connected'));

  const id = nextId++;
  const promise = new Promise((resolve, reject) => {
    pending.set(id, { resolve, reject, onProgress });
  });

  (async () => {
    const bytes = new Uint8Array(await file.arrayBuffer());
    const chunkCount = Math.max(1, Math.ceil(bytes.length / CHUNK_BYTES));

    port.postMessage({
      id, type: 'begin',
      name: file.name, size: file.size, chunkCount, options
    });

    for (let index = 0; index < chunkCount; index++) {
      const slice = bytes.subarray(index * CHUNK_BYTES, (index + 1) * CHUNK_BYTES);
      port.postMessage({ id, type: 'chunk', index, data: toBase64(slice) });
      onProgress(chunkCount > 1 ? `Sending ${index + 1} of ${chunkCount}…` : 'Sending…');
    }

    port.postMessage({ id, type: 'end' });
  })().catch((err) => {
    pending.delete(id);
    throw err;
  });

  return promise;
}

// ---------------------------------------------------------------------------
// Queue
// ---------------------------------------------------------------------------

async function enqueue(files) {
  if (!files.length || scanning) return;

  const options = {
    classify: dom.optClassify.checked,
    confidenceThreshold: Number(dom.optThreshold.value) || 0.5,
    minConfidence: Number(dom.optMinConf.value) || 0.5
  };

  scanning = true;
  dom.drop.classList.add('busy');

  for (const file of files) {
    const entry = {
      id: nextId,   // reserved by scanFile on the next line
      name: file.name,
      size: file.size,
      status: 'working',
      statusText: 'Starting…',
      file,
      report: null,
      error: null
    };
    entries.unshift(entry);
    render();

    try {
      entry.report = await scanFile(file, options, (text) => {
        entry.statusText = text;
        render();
      });
      entry.status = entry.report.matched ? 'hit' : 'safe';
    } catch (err) {
      entry.status = 'fail';
      entry.error = err.message;
    }

    if (!selectedId || selectedId === entry.id) select(entry.id);
    render();
  }

  scanning = false;
  dom.drop.classList.remove('busy');
}

function select(id) {
  selectedId = id;
  render();
  renderDetail(entries.find((e) => e.id === id));
}

function render() {
  dom.queueHead.hidden = entries.length === 0;
  const hits = entries.filter((e) => e.status === 'hit').length;
  dom.queueCount.textContent = entries.length === 1
    ? '1 file scanned'
    : `${entries.length} files scanned${hits ? `, ${hits} with findings` : ''}`;

  dom.queue.replaceChildren(...entries.map((entry) => {
    const li = document.createElement('li');
    li.className = `item ${entry.status}`;
    li.setAttribute('aria-selected', String(entry.id === selectedId));
    li.tabIndex = 0;

    const flag = document.createElement('span'); flag.className = 'flag';
    const name = document.createElement('span'); name.className = 'itemName'; name.textContent = entry.name;
    const meta = document.createElement('span'); meta.className = 'itemMeta';
    const verdict = document.createElement('span'); verdict.className = 'itemVerdict';

    if (entry.status === 'working') {
      meta.textContent = entry.statusText;
      verdict.textContent = '…';
    } else if (entry.status === 'fail') {
      meta.textContent = entry.error;
      verdict.textContent = 'not scanned';
    } else {
      const r = entry.report;
      meta.textContent = [
        r.fileType,
        formatBytes(entry.size),
        r.classification && r.classification.classified ? r.classification.category : null,
        `${(r.durationMs / 1000).toFixed(1)}s`
      ].filter(Boolean).join(' · ');
      verdict.textContent = r.matched
        ? (r.matchCount === 1 ? '1 finding' : `${r.matchCount} findings`)
        : 'clean';
    }

    li.append(flag, name, meta, verdict);
    li.addEventListener('click', () => select(entry.id));
    li.addEventListener('keydown', (event) => {
      if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); select(entry.id); }
    });
    return li;
  }));
}

// ---------------------------------------------------------------------------
// Detail view
// ---------------------------------------------------------------------------

function renderDetail(entry) {
  if (!entry) return;
  dom.detailEmpty.hidden = true;
  dom.detailBody.hidden = false;
  dom.detailBody.replaceChildren();

  const add = (node) => dom.detailBody.append(node);
  const block = (heading, ...children) => {
    const section = document.createElement('section');
    section.className = 'block';
    if (heading) {
      const h3 = document.createElement('h3');
      h3.textContent = heading;
      section.append(h3);
    }
    section.append(...children);
    return section;
  };

  // ---- verdict ----
  const verdict = document.createElement('div');
  verdict.className = `verdict ${entry.status === 'working' ? '' : entry.status}`;
  const h2 = document.createElement('h2');
  const file = document.createElement('p'); file.className = 'file'; file.textContent = entry.name;
  const facts = document.createElement('p'); facts.className = 'facts';

  if (entry.status === 'working') {
    h2.textContent = 'Scanning…';
    facts.textContent = entry.statusText;
  } else if (entry.status === 'fail') {
    h2.textContent = 'Not scanned';
    facts.textContent = entry.error;
  } else {
    const r = entry.report;
    h2.textContent = r.matched
      ? (r.matchCount === 1 ? '1 item of sensitive data' : `${r.matchCount} items of sensitive data`)
      : 'No sensitive data found';
    facts.textContent = [
      r.fileType,
      formatBytes(entry.size),
      `scanned in ${(r.durationMs / 1000).toFixed(1)}s`,
      r.ocrRegions ? `${r.ocrRegions.length} text regions read by OCR` : null
    ].filter(Boolean).join(' · ');
  }
  verdict.append(h2, file, facts);
  add(verdict);

  if (entry.status === 'working') return;

  if (entry.status === 'fail') {
    const help = document.createElement('p');
    help.className = 'note';
    help.textContent = 'Nothing was read from this file, so it is neither clean nor flagged. Check the scanner details in the top bar, then try again.';
    add(help);
    return;
  }

  const r = entry.report;

  // ---- the exe's own warnings, which change how much the verdict is worth ----
  if (r.warnings && r.warnings.length) {
    const box = document.createElement('div');
    box.className = 'warn';
    const p = document.createElement('p');
    p.textContent = 'The scanner reported problems while running. A pattern that failed to compile finds nothing, so a clean result may not mean much:';
    const ul = document.createElement('ul');
    for (const w of r.warnings) {
      const li = document.createElement('li');
      const code = document.createElement('code');
      code.textContent = w;
      li.append(code);
      ul.append(li);
    }
    box.append(p, ul);
    add(box);
  }

  // ---- classification ----
  if (r.classification) {
    const c = r.classification;
    const line = document.createElement('p');
    line.className = 'classline';
    if (c.classified) {
      line.textContent = c.category;
      const score = document.createElement('span');
      score.className = 'score';
      score.textContent = `  similarity ${c.confidence.toFixed(3)} against a threshold of ${c.threshold.toFixed(2)}`;
      line.append(score);
    } else {
      const below = document.createElement('span');
      below.className = 'below';
      below.textContent = c.confidence
        ? `Below the threshold — closest match was ${c.category} at ${c.confidence.toFixed(3)}`
        : 'Not enough text to categorise';
      line.append(below);
    }
    add(block('Document category', line));
  }

  // ---- findings ----
  if (r.matched) {
    const counts = new Map();
    for (const m of r.matches) counts.set(m.label, (counts.get(m.label) || 0) + 1);

    const labels = document.createElement('ul');
    labels.className = 'labels';
    for (const [label, count] of [...counts].sort((a, b) => b[1] - a[1])) {
      const li = document.createElement('li');
      const b = document.createElement('b');
      b.textContent = label;
      li.append(b, document.createTextNode(count > 1 ? ` ${count}` : ''));
      labels.append(li);
    }
    add(block('What was found', labels));

    const table = document.createElement('table');
    const thead = document.createElement('thead');
    const headRow = document.createElement('tr');
    for (const heading of ['Type', 'Value', 'Where']) {
      const th = document.createElement('th');
      th.textContent = heading;
      headRow.append(th);
    }
    thead.append(headRow);

    const tbody = document.createElement('tbody');
    for (const m of r.matches) {
      const tr = document.createElement('tr');

      const type = document.createElement('td');
      type.textContent = m.label;

      const value = document.createElement('td');
      value.className = 'val';
      value.textContent = m.matchedText;

      const where = document.createElement('td');
      where.className = 'where';
      where.textContent = m.source;
      if (m.isImageMatch) {
        const tag = document.createElement('span');
        tag.className = 'fromImage';
        tag.textContent = '  read from an image';
        where.append(tag);
      }

      tr.append(type, value, where);
      tbody.append(tr);
    }
    table.append(thead, tbody);
    add(block(null, table));
  }

  // ---- OCR transcript, for when a finding looks wrong ----
  if (r.ocrRegions && r.ocrRegions.length) {
    const details = document.createElement('details');
    const summary = document.createElement('summary');
    summary.textContent = `What the OCR actually read (${r.ocrRegions.length} regions)`;
    const pre = document.createElement('pre');
    pre.textContent = r.ocrRegions
      .map((region) => `${region.confidence.toFixed(2)}  ${region.text}`)
      .join('\n');
    details.append(summary, pre);
    add(details);
  }

  // ---- saves ----
  const saves = document.createElement('div');
  saves.className = 'saves';

  saves.append(
    saveButton('Save report as JSON', 'outline', () =>
      download(`${baseName(entry.name)}-scan.json`, JSON.stringify(r, null, 2), 'application/json')),
    saveButton('Save report as CSV', 'outline', () =>
      download(`${baseName(entry.name)}-scan.csv`, toCsv(r), 'text/csv')),
    saveButton('Save printable report', 'outline', () =>
      download(`${baseName(entry.name)}-scan.html`, toHtml(r), 'text/html'))
  );

  const canRedact = r.matched && isTextFile(entry.name, entry.file);
  const redact = saveButton('Save a redacted copy', '', async () => {
    const original = await entry.file.text();
    let redacted = original;
    for (const value of new Set(r.matches.map((m) => m.matchedText))) {
      redacted = redacted.split(value).join('[REDACTED]');
    }
    download(`${baseName(entry.name)}-redacted${extension(entry.name)}`, redacted, 'text/plain');
  });
  redact.disabled = !canRedact;
  saves.append(redact);

  add(block('Save', saves));

  const note = document.createElement('p');
  note.className = 'note';
  note.textContent = canRedact
    ? 'The redacted copy replaces every found value with [REDACTED]. It is a text substitution, so check the result before sending it anywhere.'
    : 'A redacted copy is only available for plain text. Rewriting a PDF, Word file or image around the found values is beyond what the scanner reports.';
  add(note);
}

function saveButton(label, variant, handler) {
  const button = document.createElement('button');
  button.type = 'button';
  if (variant) button.className = variant;
  button.textContent = label;
  button.addEventListener('click', () => handler());
  return button;
}

// ---------------------------------------------------------------------------
// Output formats
// ---------------------------------------------------------------------------

function toCsv(r) {
  const cell = (v) => {
    const s = String(v == null ? '' : v);
    return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  };
  const rows = [['file', 'file_type', 'category', 'label', 'value', 'source', 'from_image', 'regex']];
  const category = r.classification && r.classification.classified ? r.classification.category : '';

  if (!r.matches.length) {
    rows.push([r.fileName, r.fileType, category, '', '', 'no findings', '', '']);
  }
  for (const m of r.matches) {
    rows.push([r.fileName, r.fileType, category, m.label, m.matchedText, m.source, m.isImageMatch, m.regex]);
  }
  return rows.map((row) => row.map(cell).join(',')).join('\r\n') + '\r\n';
}

function toHtml(r) {
  const esc = (s) => String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

  const rows = r.matches.map((m) => `<tr>
      <td>${esc(m.label)}</td>
      <td class="val">${esc(m.matchedText)}</td>
      <td class="where">${esc(m.source)}${m.isImageMatch ? ' <em>(read from an image)</em>' : ''}</td>
    </tr>`).join('\n');

  const category = r.classification
    ? (r.classification.classified
        ? `${esc(r.classification.category)} (similarity ${r.classification.confidence.toFixed(3)})`
        : 'Not categorised')
    : 'Not requested';

  return `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>Scan report — ${esc(r.fileName)}</title>
<style>
  body { font: 14px/1.55 "Segoe UI", system-ui, sans-serif; color: #191c22; max-width: 60rem; margin: 40px auto; padding: 0 24px; }
  h1 { font-size: 20px; margin: 0 0 4px; }
  .verdict { border-left: 3px solid ${r.matched ? '#b3261e' : '#17614a'}; padding-left: 16px; margin: 24px 0 28px; }
  .verdict p { margin: 4px 0 0; color: #5c636e; }
  h2 { font-size: 22px; margin: 0; color: ${r.matched ? '#b3261e' : '#17614a'}; }
  dl { display: grid; grid-template-columns: max-content 1fr; gap: 4px 18px; margin: 0 0 28px; }
  dt { color: #5c636e; } dd { margin: 0; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th { text-align: left; font-size: 12px; color: #5c636e; border-bottom: 1px solid #d8dde1; padding: 0 10px 6px 0; }
  td { border-bottom: 1px solid #e8ecee; padding: 7px 10px 7px 0; vertical-align: top; }
  .val { font-family: "Cascadia Mono", Consolas, monospace; font-size: 12.5px; word-break: break-all; }
  .where { color: #5c636e; font-size: 12px; }
  footer { margin-top: 36px; font-size: 12px; color: #8d949e; }
  @media print { body { margin: 0; } }
</style></head><body>
<h1>File scan report</h1>
<div class="verdict">
  <h2>${r.matched
      ? (r.matchCount === 1 ? '1 item of sensitive data' : `${r.matchCount} items of sensitive data`)
      : 'No sensitive data found'}</h2>
  <p>${esc(r.fileName)}</p>
</div>
<dl>
  <dt>File type</dt><dd>${esc(r.fileType)}</dd>
  <dt>Size</dt><dd>${formatBytes(r.fileSize)}</dd>
  <dt>Category</dt><dd>${category}</dd>
  <dt>Scanned</dt><dd>${esc(r.scannedAt)} (${(r.durationMs / 1000).toFixed(1)}s)</dd>
  <dt>Types found</dt><dd>${r.labels.length ? esc(r.labels.join(', ')) : 'none'}</dd>
</dl>
${r.matched ? `<table><thead><tr><th>Type</th><th>Value</th><th>Where</th></tr></thead><tbody>
${rows}
</tbody></table>` : ''}
${r.warnings && r.warnings.length
    ? `<h3>Scanner warnings</h3><ul>${r.warnings.map((w) => `<li><code>${esc(w)}</code></li>`).join('')}</ul>`
    : ''}
<footer>AI DLP File Scanner. This report contains the sensitive values it found — handle it accordingly.</footer>
</body></html>`;
}

function download(filename, text, mimeType) {
  const url = URL.createObjectURL(new Blob([text], { type: `${mimeType};charset=utf-8` }));
  chrome.downloads.download({ url, filename, saveAs: true }, () => {
    // Revoking immediately can race the download starting; a short delay is
    // enough and the page is short-lived anyway.
    setTimeout(() => URL.revokeObjectURL(url), 30_000);
  });
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

const extension = (name) => {
  const dot = name.lastIndexOf('.');
  return dot > 0 ? name.slice(dot) : '';
};
const baseName = (name) => {
  const dot = name.lastIndexOf('.');
  return dot > 0 ? name.slice(0, dot) : name;
};
const isTextFile = (name, file) =>
  TEXT_EXTENSIONS.has(extension(name).slice(1).toLowerCase()) ||
  (file && file.type && file.type.startsWith('text/'));

function formatBytes(bytes) {
  if (!bytes) return '0 bytes';
  if (bytes < 1024) return `${bytes} bytes`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(0)} KB`;
  return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
}

// ---------------------------------------------------------------------------
// Wiring
// ---------------------------------------------------------------------------

dom.drop.addEventListener('click', () => { if (!scanning) dom.picker.click(); });
dom.drop.addEventListener('keydown', (event) => {
  if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); dom.picker.click(); }
});
dom.picker.addEventListener('change', () => {
  enqueue([...dom.picker.files]);
  dom.picker.value = '';
});

for (const type of ['dragenter', 'dragover']) {
  dom.drop.addEventListener(type, (event) => {
    event.preventDefault();
    dom.drop.classList.add('over');
  });
}
for (const type of ['dragleave', 'drop']) {
  dom.drop.addEventListener(type, () => dom.drop.classList.remove('over'));
}
dom.drop.addEventListener('drop', (event) => {
  event.preventDefault();
  enqueue([...event.dataTransfer.files]);
});

// Dropping anywhere else in the window should not navigate away from the panel.
window.addEventListener('dragover', (event) => event.preventDefault());
window.addEventListener('drop', (event) => event.preventDefault());

dom.clearBtn.addEventListener('click', () => {
  entries.length = 0;
  selectedId = null;
  dom.detailBody.hidden = true;
  dom.detailEmpty.hidden = false;
  render();
});

connect();
