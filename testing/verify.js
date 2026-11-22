#!/usr/bin/env node
/**
 * Back-end smoke run for TEST-CASES.md: checks the server, the native host and
 * ClamAV directly, with the same messages the extension sends, so a failure in
 * the browser cases can be narrowed to "back end" or "extension" in a minute.
 *
 *   node testing/verify.js [--server http://127.0.0.1:3000] [--exe path\to\AIDLPAssist.exe]
 *
 * Run `python testing/make-fixtures.py` first. No dependencies (Node 18+).
 * Prompt text goes only to the local host, never to the server: same rule as
 * the extension.
 */
'use strict';
const fs = require('fs');
const path = require('path');
const { spawn } = require('child_process');

const arg = (name, dflt) => {
  const i = process.argv.indexOf(name);
  return i > 0 && process.argv[i + 1] ? process.argv[i + 1] : dflt;
};
const ROOT = path.resolve(__dirname, '..');
const SERVER = arg('--server', 'http://127.0.0.1:3000').replace(/\/+$/, '');
const EXE = path.resolve(arg('--exe', path.join(ROOT, 'aidlp-sanitizer', 'target', 'release', 'AIDLPAssist.exe')));
const FIX = path.join(__dirname, 'fixtures');

let pass = 0, fail = 0;
const check = (id, label, ok, detail) => {
  ok ? pass++ : fail++;
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${id.padEnd(7)} ${label}${!ok && detail ? `\n        ${detail}` : ''}`);
};
const section = (t) => console.log(`\n== ${t} ==`);

// ---- native host, framed exactly as Chrome frames it ------------------------
function host() {
  const child = spawn(EXE, ['--native-host'], { cwd: path.dirname(EXE) });
  let buf = Buffer.alloc(0);
  const waiting = new Map();          // id -> handler(msg)
  child.stdout.on('data', (c) => {
    buf = Buffer.concat([buf, c]);
    while (buf.length >= 4) {
      const len = buf.readUInt32LE(0);
      if (buf.length < 4 + len) break;
      const msg = JSON.parse(buf.subarray(4, 4 + len).toString('utf8'));
      buf = buf.subarray(4 + len);
      const h = waiting.get(String(msg.id));
      if (h) h(msg);
    }
  });
  const write = (msg) => {
    const body = Buffer.from(JSON.stringify(msg), 'utf8');
    const head = Buffer.alloc(4); head.writeUInt32LE(body.length, 0);
    child.stdin.write(Buffer.concat([head, body]));
  };
  // One reply for request/response messages.
  const ask = (msg, ms = 15000) => new Promise((resolve, reject) => {
    const t = setTimeout(() => { waiting.delete(String(msg.id)); reject(new Error(`no reply to ${msg.type}`)); }, ms);
    waiting.set(String(msg.id), (m) => { clearTimeout(t); waiting.delete(String(msg.id)); resolve(m); });
    write(msg);
  });
  // A file job: upload in chunks, collect result_begin + chunks until result_end/error.
  const sanitize = (file, opts = {}) => new Promise((resolve, reject) => {
    const id = `f-${path.basename(file)}-${Date.now()}`;
    const data = fs.readFileSync(file);
    let begin = null; const parts = [];
    const t = setTimeout(() => { waiting.delete(id); reject(new Error('file job timed out')); }, 120000);
    waiting.set(id, (m) => {
      if (m.type === 'upload_ready') {
        for (let o = 0; o < data.length; o += 1024 * 1024) {
          write({ type: 'upload_chunk', id, data: data.subarray(o, o + 1024 * 1024).toString('base64') });
        }
        write({ type: 'upload_end', id });
      } else if (m.type === 'result_begin') begin = m;
      else if (m.type === 'result_chunk') parts.push(Buffer.from(m.data, 'base64'));
      else if (m.type === 'result_end' || m.type === 'error') {
        clearTimeout(t); waiting.delete(id);
        resolve(m.type === 'error' ? { error: m.message } : { ...begin, bytes: Buffer.concat(parts) });
      }
    });
    write({ type: 'upload_begin', id, name: path.basename(file), size: data.length,
      mode: opts.mode || 'mask', includeKeywords: false,
      onUnsupported: opts.onUnsupported || 'fail', archiveUnsupported: opts.archiveUnsupported || 'skip' });
  });
  return { ask, sanitize, close: () => child.stdin.end() };
}

async function serverUpload(file, name) {
  const fd = new FormData();
  fd.append('file', new Blob([fs.readFileSync(file)]), name || path.basename(file));
  const r = await fetch(`${SERVER}/api/file`, { method: 'POST', body: fd });
  let body; try { body = await r.json(); } catch { body = {}; }
  return { status: r.status, body };
}

(async () => {
  if (!fs.existsSync(path.join(FIX, 'customer-pii.txt'))) {
    console.error('No fixtures. Run: python testing/make-fixtures.py'); process.exit(2);
  }

  section('Environment');
  let health = null;
  try { health = await (await fetch(`${SERVER}/health`)).json(); } catch (e) { /* reported below */ }
  check('ENV-01', `server answers /health at ${SERVER}`, health && health.status === 'OK');
  check('ENV-02', 'server has a usable virus scanner (clamd preferred)',
    health && health.scanner && health.scanner.available, JSON.stringify(health && health.scanner));
  const pol = await (await fetch(`${SERVER}/api/policies`)).json().catch(() => null);
  const policies = (pol && pol.policies) || [];
  check('ENV-03', `server returns policies (version ${pol && pol.version}, ${policies.length} policies)`, policies.length > 0);
  check('ENV-04', `host exe exists: ${EXE}`, fs.existsSync(EXE));

  const h = host();
  try {
    const cfg = await h.ask({ type: 'config', id: 'cfg' });
    check('ENV-05', `host answers config (caps ${cfg.capabilities}, max ${Math.round(cfg.maxSizeBytes / 1048576)} MB)`,
      cfg.type === 'config' && cfg.capabilities.includes('scan_text'), JSON.stringify(cfg));

    // ---- prompts -----------------------------------------------------------
    section('Prompt scanning (local host, live server policies)');
    const scan = (id, text) => h.ask({ type: 'scan_text', id, tool: 'verify', event: 'submit', text, policies });
    const act = (r, det) => (r.matches || []).filter((m) => m.pattern === det).map((m) => m.action);
    const cases = [
      ['TXT-01', 'clean prompt has no findings', 'Summarise the rivers of India in 3 bullets',
        (r) => !r.danger && !r.matches.length && !r.warnings.length],
      ['TXT-02', 'PAN -> redact (pol-tax-id)', 'my PAN is ABCPE1234F please check',
        (r) => act(r, 'PAN').includes('redact') && !r.sanitizedText.includes('ABCPE1234F')],
      ['TXT-03', 'email -> redact (pol-contact)', 'mail priya.sharma@example.com today',
        (r) => act(r, 'EMAIL').includes('redact') && !r.sanitizedText.includes('priya.sharma@example.com')],
      ['TXT-04', 'mobile -> redact (pol-contact)', 'call me on 98765-43210',
        (r) => act(r, 'Mobile').includes('redact')],
      ['TXT-05', 'Visa card -> block (pol-payment-card)', 'card 4111 1111 1111 1111 exp 12/29',
        (r) => (r.matches || []).some((m) => m.action === 'block' && m.policyId === 'pol-payment-card')],
      ['TXT-06', 'Aadhaar -> block (pol-national-id)', 'aadhaar 2345 6789 0123',
        (r) => act(r, 'Aadhar').includes('block')],
      ['TXT-07', 'IBAN -> block (pol-bank-account)', 'wire to GB82WEST12345698765432',
        (r) => act(r, 'International A/C').includes('block')],
      ['TXT-08', 'IPv4 -> warn, left in text (pol-infra)', 'server 10.20.30.40 is down',
        (r) => r.warnings.some((w) => w.pattern === 'IPv4') && r.sanitizedText.includes('10.20.30.40')],
      ['TXT-09', 'IFSC -> warn (pol-bank-routing)', 'branch code HDFC0001234',
        (r) => r.warnings.some((w) => w.pattern === 'IFSC')],
      ['TXT-10', 'mixed prompt: redact + warn together',
        'PAN ABCPE1234F from host 10.20.30.40',
        (r) => act(r, 'PAN').includes('redact') && r.warnings.some((w) => w.pattern === 'IPv4')],
    ];
    for (const [id, label, text, ok] of cases) {
      const r = await scan(id, text);
      check(id, label, r.type === 'scan_text' && ok(r), JSON.stringify(r));
    }

    // ---- files through the local host ---------------------------------------
    section('File sanitizing (local host, mode = mask)');
    const files = [
      ['NAT-01', 'clean-notes.txt', 'clean text: supported, 0 redactions', (r) => r.supported && r.redactions === 0],
      ['NAT-02', 'customer-pii.txt', 'text: values masked', (r) => r.supported && r.redactions > 0 && !r.bytes.includes('ABCPE1234F')],
      ['NAT-03', 'customer-pii.csv', 'csv: values masked', (r) => r.supported && r.redactions > 0 && !r.bytes.includes('ABCPE1234F')],
      ['NAT-04', 'customer-pii.json', 'json: values masked', (r) => r.supported && r.redactions > 0],
      ['NAT-05', 'customer-pii.docx', 'docx: values masked inside the document', (r) => r.supported && r.redactions > 0],
      ['NAT-06', 'customer-pii.xlsx', 'xlsx: values masked inside the workbook', (r) => r.supported && r.redactions > 0],
      ['NAT-07', 'customer-pii.pdf', 'text-layer pdf: values masked', (r) => r.supported && r.redactions > 0],
      ['NAT-08', 'mixed-archive.zip', 'zip: text entry masked, image entry listed as skipped',
        (r) => r.supported && r.redactions > 0 && (r.skipped || []).length > 0],
      ['NAT-09', 'screenshot.png', 'image: refused (not treated as clean)', (r) => !!r.error],
      ['NAT-10', 'legacy-report.doc', 'legacy .doc: refused (not treated as clean)', (r) => !!r.error],
      ['NAT-11', 'large-25mb.txt', '25 MB text: under the 500 MB host cap, tail PAN masked',
        (r) => r.supported && r.redactions > 0 && !r.bytes.includes('ABCPE1234F')],
    ];
    for (const [id, name, label, ok] of files) {
      const r = await h.sanitize(path.join(FIX, name));
      const brief = r.error ? `error: ${r.error}`
        : `supported=${r.supported} redactions=${r.redactions} copied=${r.copied} skipped=${JSON.stringify(r.skipped)} note=${r.note}`;
      check(id, `${label}  [${brief.slice(0, 110)}]`, ok(r), brief);
    }
    for (const mode of ['label', 'hash', 'remove']) {
      const r = await h.sanitize(path.join(FIX, 'customer-pii.txt'), { mode });
      const line = r.bytes ? r.bytes.toString('utf8').split('\n')[1] : r.error;
      check(`NAT-M${mode[0].toUpperCase()}`, `mode=${mode}: "${line}"`, r.supported && !r.bytes.includes('ABCPE1234F'));
    }
  } finally {
    h.close();
  }

  // ---- files through the server -------------------------------------------
  section('File scanning (DLP server, ClamAV)');
  const up = [
    ['API-01', 'clean-notes.txt', 'clean file accepted and scanned', (r) => r.status === 200 && r.body.scanned === true && r.body.danger === false],
    ['API-02', 'customer-pii.txt', 'server does not redact PII; file is AV-clean and accepted', (r) => r.status === 200 && r.body.danger === false],
    ['API-03', 'installer.exe', 'blocked extension -> 400 blocked-extension', (r) => r.status === 400 && r.body.reason === 'blocked-extension'],
    ['API-04', 'cleanup.ps1', 'script host -> 400 blocked-extension', (r) => r.status === 400 && r.body.reason === 'blocked-extension'],
    ['API-05', 'app-script.js', 'source file allowed on purpose', (r) => r.status === 200],
    ['API-06', 'large-25mb.txt', 'over the 20 MB server cap -> rejected, not saved', (r) => r.status >= 400],
  ];
  for (const [id, name, label, ok] of up) {
    const r = await serverUpload(path.join(FIX, name));
    check(id, `${label}  [HTTP ${r.status} ${r.body.reason || (r.body.scan && r.body.scan.reason) || r.body.message || ''}]`, ok(r), JSON.stringify(r.body));
  }
  {
    // EICAR built in memory: on disk Defender would remove it first.
    const eicar = 'X5O!P%@AP[4' + String.fromCharCode(92) + 'PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';
    const fd = new FormData();
    fd.append('file', new Blob([eicar]), 'eicar.txt');
    const r = await fetch(`${SERVER}/api/file`, { method: 'POST', body: fd });
    const b = await r.json().catch(() => ({}));
    check('API-07', `EICAR -> 400 virus (reason ${b.reason})`, r.status === 400 && b.danger === true, JSON.stringify(b));
  }

  // Server-side cleanup of files this run left in uploads/.
  const uploads = path.join(ROOT, 'ai-dlp-server', 'uploads');
  if (fs.existsSync(uploads)) {
    const ours = new Set(['clean-notes.txt', 'customer-pii.txt', 'app-script.js']);
    for (const f of fs.readdirSync(uploads)) {
      const m = /^\d+-(.+)$/.exec(f);
      if (m && ours.has(m[1]) && Date.now() - fs.statSync(path.join(uploads, f)).mtimeMs < 10 * 60 * 1000) {
        fs.unlinkSync(path.join(uploads, f));
      }
    }
  }

  console.log(`\n${pass} passed, ${fail} failed`);
  process.exit(fail ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(2); });
