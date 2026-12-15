/**
 * Tests for native.js — the local (Rust host) scan engine.
 *
 *   node test/native-host-test.js
 *
 * Runs the REAL native.js against a fake native-messaging port that speaks the
 * same protocol as aidlp-sanitizer/src/main.rs, so these assert the shipped
 * transport rather than a description of it.
 *
 * The load-bearing assertions are the ones about what is NOT reported as clean:
 * a host that is not installed, a format the host refuses, and a file it copied
 * through untouched must all come back as "no verdict", because content.js
 * treats `ok:true, danger:false` as permission to upload.
 */
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const ROOT = path.join(__dirname, '..');
const NATIVE_SRC = fs.readFileSync(path.join(ROOT, 'native.js'), 'utf8');
const BACKGROUND_SRC = fs.readFileSync(path.join(ROOT, 'background.js'), 'utf8');

let failures = 0;
function check(name, cond, detail = '') {
  console.log(`${cond ? 'PASS' : 'FAIL'}  ${name}${detail ? ' — ' + detail : ''}`);
  if (!cond) failures++;
}

const b64 = (s) => Buffer.from(s, 'binary').toString('base64');
const unb64 = (s) => Buffer.from(s, 'base64').toString('binary');
const wait = (ms) => new Promise((r) => setTimeout(r, ms));

/**
 * A stand-in for the Rust host.
 *
 * Deliberately mirrors main.rs's ordering — upload_ready before any chunk,
 * result_begin before the chunks, result_end last — because native.js swaps its
 * message handler between those steps and an out-of-order host would break it.
 */
function makeHost(opts = {}) {
  const {
    maxSizeBytes = 500 * 1024 * 1024,
    redactions = 0,
    note = '',
    skipped = null,
    supported = true,
    copied = false,
    result = 'CLEANED',
    chunkSize = 4,
    // failure injection
    connectThrows = false,
    neverConnects = false,      // host not registered: disconnects at once
    errorOnUpload = null,       // reply with {type:'error'} during the chunks
    errorOnEnd = null,          // reply with {type:'error'} instead of a result
    omitSupported = false,      // an older exe that has neither field
  } = opts;

  const seen = { uploads: [], configs: 0, order: [] };
  let msgFns = [];
  let discFns = [];
  let open = false;
  const buffers = new Map();

  const emit = (m) => setTimeout(() => msgFns.forEach((fn) => fn(m)), 0);

  const port = {
    postMessage(m) {
      if (!open) return;
      seen.order.push(m.type);

      if (m.type === 'config') {
        seen.configs++;
        return emit({ type: 'config', id: m.id, maxSizeBytes, capabilities:opts.capabilities || [], modes: ['mask', 'label', 'hash', 'remove'] });
      }

      if (m.type === 'upload_begin') {
        if (m.size > maxSizeBytes) {
          return emit({ type: 'error', id: m.id, message: 'file exceeds cap', maxSizeBytes });
        }
        buffers.set(m.id, { begin: m, data: '' });
        return emit({ type: 'upload_ready', id: m.id });
      }

      if (m.type === 'upload_chunk') {
        const up = buffers.get(m.id);
        if (up) up.data += unb64(m.data);
        if (errorOnUpload) emit({ type: 'error', id: m.id, message: errorOnUpload });
        return;
      }

      if (m.type === 'upload_end') {
        const up = buffers.get(m.id);
        buffers.delete(m.id);
        if (up) seen.uploads.push({ ...up.begin, received: up.data });
        if (errorOnEnd) return emit({ type: 'error', id: m.id, message: errorOnEnd });

        const head = {
          type: 'result_begin', id: m.id, name: up && up.begin.name,
          size: result.length, redactions, note,
        };
        if (!omitSupported) { head.supported = supported; head.copied = copied; }
        if (skipped) head.skipped = skipped;
        if (opts.image) head.image = opts.image;
        if (opts.truncated) head.size += 2;
        emit(head);

        for (let i = 0, seq = 0; i < result.length; i += chunkSize, seq++) {
          emit({ type: 'result_chunk', id: m.id, seq, data: b64(result.slice(i, i + chunkSize)) });
        }
        return emit({ type: 'result_end', id: m.id });
      }

      return emit({ type: 'error', id: m.id, message: `unknown type: ${m.type}` });
    },
    onMessage: { addListener(fn) { msgFns.push(fn); } },
    onDisconnect: { addListener(fn) { discFns.push(fn); } },
    disconnect() { open = false; msgFns = []; discFns = []; },
  };

  return {
    seen,
    connectNative() {
      if (connectThrows) throw new Error('Access to the specified native messaging host is forbidden.');
      open = true;
      if (neverConnects) {
        setTimeout(() => {
          open = false;
          sandboxRef.chrome.runtime.lastError = { message: 'Specified native messaging host not found.' };
          discFns.forEach((fn) => fn());
          sandboxRef.chrome.runtime.lastError = null;
        }, 0);
      }
      return port;
    },
  };
}

let sandboxRef = null;

/** A fresh realm per scenario — native.js caches its config and its port. */
function load(hostOpts = {}, storage = {}, { withBackground = false } = {}) {
  const host = makeHost(hostOpts);
  const session = {};
  const sent = [];

  const sandbox = {
    console: { log() {}, warn() {}, error() {} },
    setTimeout, clearTimeout, setInterval, clearInterval,
    Promise, Map, Set, JSON, Math, Date, String, Number, Array, Object, Boolean,
    RegExp, Error, Uint8Array, Blob, URL, AbortController, fetch, FormData,
    btoa: (s) => Buffer.from(s, 'binary').toString('base64'),
    atob: (s) => Buffer.from(s, 'base64').toString('binary'),
    indexedDB: null,
    importScripts() { /* background.js loads native.js itself below */ },
    chrome: {
      runtime: {
        id: 'abcdefghijklmnopabcdefghijklmnop',
        lastError: null,
        connectNative: (name) => host.connectNative(name),
        onMessage: { addListener(fn) { sandbox.__onMessage = fn; } },
        onConnect: { addListener(fn) { sandbox.__onConnect = fn; } },
        sendMessage: async (m) => { sent.push(m); return undefined; },
      },
      storage: {
        local: { get: async (keys) => {
          const out = {};
          for (const k of [].concat(keys)) if (k in storage) out[k] = storage[k];
          return out;
        } },
        session: {
          get: async (k) => ({ [k]: session[k] }),
          set: async (obj) => { Object.assign(session, obj); },
        },
        onChanged: { addListener(fn) { sandbox.__onStorageChanged = fn; } },
      },
      tabs: { sendMessage() {} },
      offscreen: { hasDocument: async () => false },
      downloads: { download() {}, onChanged: { addListener() {} } },
    },
  };
  sandbox.globalThis = sandbox;
  sandbox.self = sandbox;
  sandboxRef = sandbox;

  vm.createContext(sandbox);
  vm.runInContext(fs.readFileSync(path.join(ROOT, 'image-guard.js'), 'utf8'), sandbox);
  vm.runInContext(NATIVE_SRC, sandbox, { filename: 'native.js' });
  if (withBackground) vm.runInContext(BACKGROUND_SRC, sandbox, { filename: 'background.js' });

  return { sandbox, host, sent, N: sandbox.AIDLP_NATIVE };
}

const fileBlob = (text) => new Blob([Buffer.from(text, 'binary')]);
const fileMeta = (name, text) => ({ name, size: text.length, mimeType: 'text/plain' });
const scan = (N, name, text) => N.scanBlob(fileBlob(text), fileMeta(name, text));
const asText = (bytes) => Buffer.from(Array.from(bytes || [])).toString('binary');

(async () => {
  // ===== config / health ==================================================
  {
    const { N, host } = load();
    const cfg = await N.config();
    check('config: the host answers with its cap and modes',
      cfg.ok && cfg.maxSizeBytes === 500 * 1024 * 1024 && cfg.modes.includes('hash'),
      JSON.stringify(cfg));

    await N.config();
    check('config: cached, not re-asked on every call', host.seen.configs === 1,
      `configs=${host.seen.configs}`);

    const forced = await N.config({ force: true });
    check('config: force re-asks', host.seen.configs === 2 && forced.ok);
  }

  {
    const { N } = load({ neverConnects: true });
    const cfg = await N.config();
    check('config: an unregistered host is an error, not a hang',
      !cfg.ok && /not found/i.test(cfg.error), JSON.stringify(cfg));
    check('config: the error says how to fix it',
      /install-windows\.ps1/.test(cfg.error), cfg.error);
  }

  {
    const { N } = load({ connectThrows: true });
    const cfg = await N.config();
    check('config: a refused connection is reported', !cfg.ok && /forbidden/i.test(cfg.error),
      JSON.stringify(cfg));
  }

  // ===== the round-trip ===================================================
  {
    const { N, host } = load({ redactions: 3, result: 'CLEANED FILE' });
    const v = await scan(N, 'hr.txt', 'PAN ABCDE1234F here');

    check('scan: sensitive file reported as danger', v.ok === true && v.danger === true,
      JSON.stringify({ ok: v.ok, danger: v.danger }));
    check('scan: the finding is Sensitive, not Infected', v.category === 'Sensitive file');
    check('scan: the redaction count comes through', v.redactions === 3);
    check('scan: the cleaned copy comes back as raw bytes, ready to stream',
      !!v.sanitized && asText(v.sanitized.bytes) === 'CLEANED FILE',
      v.sanitized && asText(v.sanitized.bytes));
    check('scan: the host received the original bytes intact',
      host.seen.uploads[0] && host.seen.uploads[0].received === 'PAN ABCDE1234F here',
      host.seen.uploads[0] && host.seen.uploads[0].received);
    check('scan: the protocol ran in order',
      host.seen.order.join(',').includes('upload_begin,upload_chunk,upload_end'),
      host.seen.order.join(','));
  }

  {
    const { N } = load({ redactions: 0, result: 'UNCHANGED' });
    const v = await scan(N, 'clean.txt', 'nothing to see');
    check('scan: a clean file is clean and carries no copy',
      v.ok === true && v.danger === false && v.sanitized === null,
      JSON.stringify({ ok: v.ok, danger: v.danger, sanitized: v.sanitized }));
  }

  // ===== archive entries the host could not read ==========================
  //
  // The case these cover: a zip of spreadsheets plus one logo. The host now
  // cleans the spreadsheets and hands the logo back untouched, and the whole
  // point is that the gate can NAME the logo rather than quietly shipping it.
  {
    const { N } = load({
      redactions: 2,
      result: 'CLEANED ZIP',
      note: '1 entry left as-is (NOT redacted): images/logo.png',
      skipped: [{ name: 'images/logo.png', reason: "'.png' has no text the scanner can read" }]
    });
    const v = await scan(N, 'bundle.zip', 'PK...');

    check('archive: the readable entries still count as redactions',
      v.ok === true && v.danger === true && v.redactions === 2,
      JSON.stringify({ ok: v.ok, danger: v.danger, redactions: v.redactions }));
    check('archive: the skipped entry is named, not just counted',
      Array.isArray(v.skipped) && v.skipped.length === 1
        && v.skipped[0].name === 'images/logo.png',
      JSON.stringify(v.skipped));
    check('archive: the skipped entry carries a reason',
      !!(v.skipped && v.skipped[0] && /png/.test(v.skipped[0].reason)),
      v.skipped && v.skipped[0] && v.skipped[0].reason);
    check('archive: a cleaned copy still comes back',
      !!v.sanitized && asText(v.sanitized.bytes) === 'CLEANED ZIP',
      v.sanitized && asText(v.sanitized.bytes));
  }

  // Nothing sensitive found, but something was never looked at. This must NOT
  // collapse into a plain clean verdict — that is the case that used to let an
  // uninspected entry through with no trace of it anywhere.
  {
    const { N } = load({
      redactions: 0,
      result: 'UNCHANGED ZIP',
      skipped: [{ name: 'bin/tool.exe', reason: 'binary or unrecognized content' }]
    });
    const v = await scan(N, 'bundle.zip', 'PK...');

    check('archive: no findings still reports what was skipped',
      v.ok === true && v.danger === false
        && Array.isArray(v.skipped) && v.skipped.length === 1
        && v.skipped[0].name === 'bin/tool.exe',
      JSON.stringify({ danger: v.danger, skipped: v.skipped }));
  }

  // An older host that predates the field must not crash the gate.
  {
    const { N } = load({ redactions: 1, result: 'CLEANED' });
    const v = await scan(N, 'bundle.zip', 'PK...');
    check('archive: a host that sends no skipped list yields an empty one',
      Array.isArray(v.skipped) && v.skipped.length === 0,
      JSON.stringify(v.skipped));
  }

  // ===== the three ways "nothing was inspected" can look ==================
  {
    const { N } = load({ redactions: 0, copied: true, supported: false,
      note: "format '.png' is not redactable — copied through UNCHANGED (UNSAFE)" });
    const v = await scan(N, 'shot.png', 'binary');
    check('scan: a pass-through is unscanned, NOT clean',
      v.ok === false && v.unscanned === true, JSON.stringify(v));
  }

  {
    // An older exe sends neither `supported` nor `copied`; the note is all
    // there is to go on.
    const { N } = load({ redactions: 0, omitSupported: true,
      note: "format '.png' is not redactable — copied through UNCHANGED (UNSAFE)" });
    const v = await scan(N, 'shot.png', 'binary');
    check('scan: an older host without the flags is still read correctly',
      v.ok === false && v.unscanned === true, JSON.stringify(v));
  }

  {
    const { N } = load({ errorOnEnd: "Cannot safely sanitize '.png'. Refusing so no uncleaned file is produced." });
    const v = await scan(N, 'shot.png', 'binary');
    check('scan: a refusal is a failed scan, not a clean verdict',
      v.ok === false && v.unscanned === true && /Refusing/.test(v.error), JSON.stringify(v));
  }

  {
    const { N } = load({ maxSizeBytes: 8 });
    const v = await scan(N, 'big.txt', 'far too long for the cap');
    check('scan: over the host cap is refused before any upload',
      v.ok === false && v.unscanned === true && /too large/.test(v.error), JSON.stringify(v));
  }

  {
    const v = await load().N.scanBlob(new Blob([]), { name: 'huge.bin' });
    check('scan: a file whose bytes never arrived is unscanned',
      v.ok === false && v.unscanned === true, JSON.stringify(v));
  }

  // An error mid-upload must surface. Swallowing it leaves upload_end waiting
  // for a result the host will never send — a hang, not a failure.
  {
    const { N } = load({ errorOnUpload: 'disk full' });
    const v = await Promise.race([
      scan(N, 'hr.txt', 'x'.repeat(50)),
      wait(4000).then(() => ({ hung: true })),
    ]);
    check('scan: an error during the upload surfaces instead of hanging',
      v && v.ok === false && !v.hung, JSON.stringify(v));
  }

  // ===== serialisation ====================================================
  // One stdio pipe, no multiplexing: two jobs at once would interleave their
  // chunks into each other's temp files.
  {
    const { N, host } = load({ redactions: 1, result: 'A' });
    await Promise.all([
      scan(N, 'one.txt', 'first'),
      scan(N, 'two.txt', 'second'),
    ]);
    const names = host.seen.uploads.map((u) => `${u.name}:${u.received}`);
    check('serial: concurrent scans do not interleave on the port',
      names.length === 2 && names.includes('one.txt:first') && names.includes('two.txt:second'),
      names.join(' | '));

    const begins = host.seen.order.filter((t) => t === 'upload_begin' || t === 'upload_end');
    check('serial: the second job starts only after the first ends',
      begins.join(',') === 'upload_begin,upload_end,upload_begin,upload_end', begins.join(','));
  }

  // A dead host must not wedge every later job behind a rejected promise.
  {
    const { N } = load({ errorOnEnd: 'boom' });
    const first = await scan(N, 'a.txt', 'x');
    const second = await scan(N, 'b.txt', 'y');
    check('serial: the chain survives a failed job',
      first.ok === false && second.ok === false && /boom/.test(second.error),
      JSON.stringify(second));
  }

  // ===== options ==========================================================
  {
    const { N, host } = load({}, {
      aidlp_native: { hostName: 'com.example.other', mode: 'hash', includeKeywords: true, onUnsupported: 'copy' },
    });
    await scan(N, 'hr.txt', 'x');
    const begin = host.seen.uploads[0];
    check('options: the stored mode and flags reach the host',
      begin.mode === 'hash' && begin.includeKeywords === true && begin.onUnsupported === 'copy',
      JSON.stringify({ mode: begin.mode, kw: begin.includeKeywords, un: begin.onUnsupported }));
  }

  // The gate describes the finding from this: 'remove' deletes the value, the
  // other three leave a substitute, and those are different things to tell a
  // user about a file they are uploading.
  {
    const { N } = load({ redactions: 1 }, { aidlp_native: { mode: 'hash' } });
    const v = await scan(N, 'hr.txt', 'x');
    check('options: the verdict reports which mode actually ran', v.mode === 'hash',
      JSON.stringify(v.mode));
  }

  {
    const { N } = load({}, { aidlp_native: { mode: 'nonsense', onUnsupported: 'nonsense' } });
    const opts = await N.options();
    check('options: a bad stored value falls back to the safe default',
      opts.mode === 'mask' && opts.onUnsupported === 'fail', JSON.stringify(opts));
  }

  // ===== the engine switch ================================================
  {
    const { N } = load({}, {});
    check('engine: defaults to the API', (await N.engine()) === 'api');
  }
  {
    const { N } = load({}, { aidlp_scan_engine: 'native' });
    check('engine: the popup\'s choice is honoured', (await N.engine()) === 'native');
  }
  {
    const { N } = load({}, { aidlp_scan_engine: 'martian' });
    check('engine: an unknown value falls back to the API', (await N.engine()) === 'api');
  }

  // ===== the worker's file-scan port ======================================
  //
  // Files stream in over a port and the cleaned copy streams back out, so the
  // whole exchange is asserted here rather than a single request/response.

  /** Drive background.js's onConnect handler the way content.js does. */
  function openScanPort(sandbox) {
    const inbound = [];
    let gone = false;
    let onMessage = null;
    const port = {
      name: 'aidlp-file-scan',
      sender: { tab: { id: 7 } },
      onMessage: { addListener(fn) { onMessage = fn; } },
      onDisconnect: { addListener() {} },
      postMessage(m) { if (!gone) inbound.push(m); },
      disconnect() { gone = true; },
    };
    sandbox.__onConnect(port);

    return {
      inbound,
      async send(name, text, { chunkBytes = 4, truncate = 0 } = {}) {
        onMessage({ type: 'begin', tool: 'chatgpt', file: { name, size: text.length, mimeType: 'text/plain' } });
        const body = truncate ? text.slice(0, text.length - truncate) : text;
        for (let i = 0; i < body.length; i += chunkBytes) {
          onMessage({ type: 'chunk', data: b64(body.slice(i, i + chunkBytes)) });
        }
        onMessage({ type: 'end' });
        await wait(250);
        return inbound;
      },
    };
  }

  // The worker must NOT quietly post the bytes to the server when the local
  // engine is the one that was chosen.
  {
    const { sandbox } = load({ redactions: 2, result: 'CLEANED' },
      { aidlp_scan_engine: 'native' }, { withBackground: true });
    const p = openScanPort(sandbox);
    const out = await p.send('hr.txt', 'PAN ABCDE1234F');

    const head = out.find((m) => m.type === 'verdict');
    check('routing: a file scan goes to the local engine when it is selected',
      head && head.verdict.engine === 'native' && head.verdict.danger === true,
      JSON.stringify(head && head.verdict));

    // Slices arrive one message at a time, and the verdict carries no bytes —
    // putting them back on it would rebuild the single giant message the port
    // exists to avoid.
    check('routing: the cleaned copy streams back separately from the verdict',
      head && head.hasClean === true && head.verdict.sanitized.bytes === undefined,
      JSON.stringify(head && head.verdict.sanitized));

    const clean = out.filter((m) => m.type === 'clean').map((m) => unb64(m.data)).join('');
    check('routing: the streamed copy reassembles to the cleaned file',
      clean === 'CLEANED' && out[out.length - 1].type === 'done',
      `${JSON.stringify(clean)} last=${out[out.length - 1].type}`);
  }

  // Chunks are sliced and base64'd independently, so the worker has to decode
  // each on its own — joining the strings first corrupts anything whose slices
  // are not exact multiples of three bytes.
  {
    const { sandbox, host } = load({ redactions: 1 }, { aidlp_scan_engine: 'native' }, { withBackground: true });
    const body = 'abcdefghij';                 // 10 bytes: slices of 4 pad twice
    await openScanPort(sandbox).send('odd.txt', body, { chunkBytes: 4 });
    check('routing: padded chunks reassemble byte-for-byte',
      host.seen.uploads[0] && host.seen.uploads[0].received === body,
      host.seen.uploads[0] && JSON.stringify(host.seen.uploads[0].received));
  }

  // A short read means the page handed over a truncated file. Scanning it would
  // produce a verdict about bytes that are not the ones being uploaded.
  {
    const { sandbox, host } = load({}, { aidlp_scan_engine: 'native' }, { withBackground: true });
    const out = await openScanPort(sandbox).send('cut.txt', 'abcdefghij', { truncate: 3 });
    check('routing: a truncated upload is an error, not a verdict',
      out.length === 1 && out[0].type === 'error' && /of 10 bytes/.test(out[0].error),
      JSON.stringify(out));
    check('routing: a truncated upload never reaches the host',
      host.seen.uploads.length === 0, `uploads=${host.seen.uploads.length}`);
  }

  {
    const { sandbox } = load({}, { aidlp_scan_engine: 'native' }, { withBackground: true });
    let replied = null;
    sandbox.__onMessage({ type: 'AI_DLP_NATIVE_STATUS' }, {}, (r) => { replied = r; });
    await wait(200);
    check('routing: the popup can read the local host status through the worker',
      replied && replied.ok === true && replied.engine === 'native' && replied.maxSizeBytes > 0,
      JSON.stringify(replied));
  }

  // Image protection must apply regardless of the selected file engine.
  for (const engine of ['api', 'native']) {
    const {sandbox, host} = load({}, {aidlp_scan_engine:engine}, {withBackground:true});
    const out = await openScanPort(sandbox).send('screenshot.png','ORIGINAL');
    const v = out.find(m => m.type === 'verdict')?.verdict;
    check(`image ${engine}: old host blocks instead of passing through`, v && !v.ok && v.forceBlock);
    check(`image ${engine}: incompatible host receives no image`, host.seen.uploads.length === 0);
  }
  {
    const image = {imageProtection:true, scanComplete:true, outputName:'photo-sanitized.png', mimeType:'image/png'};
    const {N, host} = load({capabilities:['image_ocr_v1'], image});
    const v = await N.scanBlob(fileBlob('ORIGINAL'), {name:'photo.jpg',imageProtection:true,policies:[]});
    check('clean image still returns flattened output with correct name and MIME', v.ok && v.scanComplete && v.sanitized.name === 'photo-sanitized.png' && v.sanitized.mimeType === 'image/png');
    check('image job carries protection and policies', host.seen.uploads[0].imageProtection && Array.isArray(host.seen.uploads[0].policies));
  }
  {
    const {N} = load({truncated:true});
    const v = await scan(N,'file.txt','ORIGINAL');
    check('truncated native output never releases a file', !v.ok);
  }
  {
    const image = {imageProtection:true,scanComplete:true,outputName:'shot-sanitized.png',mimeType:'image/png'};
    const {sandbox} = load({capabilities:['image_ocr_v1'],image,result:'CLEAN'},{aidlp_scan_engine:'api'},{withBackground:true});
    let uploaded = null;
    // What /api/file really answers: it checks the name and never the contents.
    const reply = {success:true,danger:false,scanned:false,scan:{danger:false,scanned:false,reason:'no-content-scan'}};
    sandbox.fetch = async (url, options) => { uploaded = await options.body.get('file').text(); return {ok:true,json:async()=>reply}; };
    const out = await openScanPort(sandbox).send('shot.jpg','SECRET');
    check('image API: the server receives sanitized bytes only',uploaded==='CLEAN');
    check('image API: a locally scanned image is released when the server allows its name',
      out.some(m=>m.type==='verdict' && m.verdict.ok && m.verdict.scanComplete), JSON.stringify(out));
    const blocks = async (name, fetch) => {
      sandbox.fetch = fetch;
      const res = await openScanPort(sandbox).send(`${name}.jpg`,'SECRET');
      check(`image API: ${name} blocks`,res.some(m=>m.type==='verdict' && !m.verdict.ok && m.verdict.forceBlock), JSON.stringify(res));
    };
    await blocks('a refused file type', async () => ({ok:false,status:400,json:async()=>({success:false,danger:true,message:'not allowed'})}));
    await blocks('a danger flag on a 200', async () => ({ok:true,json:async()=>({...reply,danger:true})}));
    await blocks('a server error', async () => ({ok:false,status:500,json:async()=>({success:false})}));
    await blocks('an unrecognised reply', async () => ({ok:true,json:async()=>({})}));
    await blocks('an unreachable server', async () => { throw new Error('offline'); });
    // Only images are scanned on the device in API mode; anything else the
    // server did not read is still reported as unscanned.
    sandbox.fetch = async () => ({ok:true,json:async()=>reply});
    const doc = await openScanPort(sandbox).send('notes.txt','SECRET');
    check('file API: a name check alone still counts as unscanned',
      doc.some(m=>m.type==='verdict' && !m.verdict.ok && m.verdict.unscanned), JSON.stringify(doc));
  }
  console.log(failures ? `\n${failures} check(s) failed` : '\nall checks passed');
  process.exit(failures ? 1 : 0);
})();
