/**
 * Native-messaging engine — the local sanitizer (Rust host).
 * ===========================================================================
 * The second of the two scan engines. background.js picks between them:
 *
 *   api     — POST the bytes to the DLP server (/api/file). Central, needs a
 *             reachable server, and the file leaves the machine.
 *   native  — hand the bytes to the local host over Chrome native messaging.
 *             Nothing leaves the machine, and the host gives back a REDACTED
 *             COPY of the file rather than a yes/no verdict.
 *
 * That difference is the whole reason this file exists. The server answers
 * "is this infected?"; the local host answers "here is the same file with the
 * sensitive values taken out, and here is how many there were". So the native
 * path can do something the API path cannot: let the upload go ahead with the
 * cleaned copy instead of refusing it.
 *
 * Wire protocol (the host side lives in aidlp-sanitizer/src/main.rs):
 *   -> {type:'config'}                     <- {type:'config',maxSizeBytes,modes}
 *   -> {type:'upload_begin',id,name,size,mode,includeKeywords,onUnsupported}
 *                                          <- {type:'upload_ready',id}
 *   -> {type:'upload_chunk',id,data}  ...  (base64, repeated)
 *   -> {type:'upload_end',id}
 *                                          <- {type:'result_begin',id,size,
 *                                               redactions,note,supported,copied}
 *                                          <- {type:'result_chunk',id,seq,data}
 *                                          <- {type:'result_end',id}
 *                                          <- {type:'error',id,message}
 *
 * Prompt text (always this engine, whatever the file setting — see scanText):
 *   -> {type:'scan_text',id,tool,event,text,policies}
 *                                          <- {type:'scan_text',id,danger,
 *                                               removedValues,replacements,
 *                                               matches,warnings,...}
 *
 * For FILES there is ONE port and ONE promise chain. The host is a single stdio pipe
 * with no multiplexing beyond the `id` field, so two overlapping jobs would
 * interleave their chunks on the same stream. Everything here is serialised.
 *
 * Loaded by background.js through importScripts, so it publishes a global
 * rather than exporting — the same contract the content scripts use.
 */
'use strict';

(() => {
  // ---- constants ---------------------------------------------------------

  const DEFAULT_HOST = 'com.aidlp.regex_ocr';

  const ENGINE_KEY = 'aidlp_scan_engine';   // 'api' | 'native'
  const NATIVE_KEY = 'aidlp_native';        // host name + sanitize options
  const JOBS_KEY = 'aidlp_native_jobs';
  // The host's own size cap, published for content.js. The upload gate has to
  // know how big a file this engine will take BEFORE it starts reading one,
  // and it cannot ask the host itself — so whenever we learn the cap, we leave
  // it where the gate can find it.
  const MAX_KEY = 'aidlp_native_max';
  const ENGINES = ['api', 'native'];
  const MODES = ['mask', 'label', 'hash', 'remove'];
  const ON_UNSUPPORTED = ['fail', 'copy'];
  const ARCHIVE_UNSUPPORTED = ['skip', 'fail'];

  const NATIVE_DEFAULTS = {
    hostName: DEFAULT_HOST,
    mode: 'mask',
    includeKeywords: false,
    // 'fail' is the safe default and matches the host's own: a format it
    // cannot rewrite is refused rather than passed through unredacted.
    onUnsupported: 'fail',
    // Archives are the opposite case, and 'skip' is the safer default there.
    //
    // A zip holding ten spreadsheets and one logo used to be refused whole
    // because of the logo. The gate then saw "unscannable", and the default
    // onUnscannable policy is 'allow' — so the ORIGINAL archive was uploaded,
    // spreadsheets and all. Skipping the logo and redacting the ten
    // spreadsheets leaks strictly less, and names the logo while doing it.
    archiveUnsupported: 'skip'
  };

  // Extension -> host allows very large messages; host -> extension is capped
  // at 1 MB, which is why the host streams its side in ~480 KiB pieces.
  const UPLOAD_CHUNK = 4 * 1024 * 1024;

  // A config round-trip is what proves the host is installed and running, so
  // it doubles as the health check. Cached briefly: every upload asks for it.
  const CONFIG_TTL_MS = 30 * 1000;

  // Nothing should sit on the port forever. This is an IDLE budget, not a
  // deadline: the clock restarts on every frame in either direction, including
  // the host's progress beats.
  //
  // It used to be a deadline, and that was wrong. Redaction time scales with
  // the file — a 100 MB PDF takes minutes — so any fixed number is either too
  // short for big files or useless for catching a wedged host. Silence is the
  // signal that actually means something: the host beats every 5 s while it
  // works, so nothing moving for five minutes means nothing is coming.
  const IDLE_TIMEOUT_MS = 5 * 60 * 1000;

  const DB_NAME = 'aidlp-native';
  const STORE_UP = 'uploads';
  const STORE_DOWN = 'downloads';

  const TAG = '[AI-DLP:native]';

  // ---- settings ----------------------------------------------------------

  let cachedEngine = null;
  let cachedOpts = null;

  function normaliseOpts(stored) {
    const o = Object.assign({}, NATIVE_DEFAULTS, stored || {});
    if (typeof o.hostName !== 'string' || !o.hostName.trim()) o.hostName = DEFAULT_HOST;
    o.hostName = o.hostName.trim();
    if (!MODES.includes(o.mode)) o.mode = NATIVE_DEFAULTS.mode;
    if (!ON_UNSUPPORTED.includes(o.onUnsupported)) o.onUnsupported = NATIVE_DEFAULTS.onUnsupported;
    if (!ARCHIVE_UNSUPPORTED.includes(o.archiveUnsupported)) {
      o.archiveUnsupported = NATIVE_DEFAULTS.archiveUnsupported;
    }
    o.includeKeywords = !!o.includeKeywords;
    return o;
  }

  async function options() {
    if (cachedOpts) return cachedOpts;
    try {
      const stored = await chrome.storage.local.get([NATIVE_KEY]);
      cachedOpts = normaliseOpts(stored && stored[NATIVE_KEY]);
    } catch (_) {
      cachedOpts = normaliseOpts(null);
    }
    return cachedOpts;
  }

  async function engine() {
    if (cachedEngine) return cachedEngine;
    try {
      const stored = await chrome.storage.local.get([ENGINE_KEY]);
      const v = stored && stored[ENGINE_KEY];
      cachedEngine = ENGINES.includes(v) ? v : 'api';
    } catch (_) {
      cachedEngine = 'api';
    }
    return cachedEngine;
  }

  // The popup writes straight to storage; both caches follow it without a
  // reload, and a changed host name must invalidate the open port too.
  try {
    chrome.storage.onChanged.addListener((changes, area) => {
      if (area !== 'local') return;
      if (changes[ENGINE_KEY]) {
        const v = changes[ENGINE_KEY].newValue;
        cachedEngine = ENGINES.includes(v) ? v : 'api';
        console.log(TAG, 'scan engine is now', cachedEngine);
      }
      if (changes[NATIVE_KEY]) {
        const before = cachedOpts;
        cachedOpts = normaliseOpts(changes[NATIVE_KEY].newValue);
        if (!before || before.hostName !== cachedOpts.hostName) {
          config.cache = null;
          dropPort('host name changed');
          dropTextPort('host name changed');
        }
      }
    });
  } catch (_) { /* no storage access */ }

  // ---- the port ----------------------------------------------------------
  //
  // One connection, reused. `onPortError` is how a disconnect (host missing,
  // host crashed, host exited) reaches whichever operation is waiting — without
  // it a dead host would hang the upload gate until its timeout.

  let port = null;
  let portHost = null;
  let activeHandlers = null;
  let onPortError = null;
  let bumpIdle = null;
  let chain = Promise.resolve();

  function ensurePort(hostName) {
    if (port && portHost === hostName) return port;
    if (port) dropPort('host name changed');

    // connectNative throws synchronously when the permission is missing; the
    // "host not found" case arrives later as a disconnect instead.
    port = chrome.runtime.connectNative(hostName);
    portHost = hostName;

    port.onMessage.addListener((m) => {
      if (bumpIdle) bumpIdle();            // anything at all means "still alive"
      if (activeHandlers && activeHandlers.onMessage) activeHandlers.onMessage(m);
    });
    port.onDisconnect.addListener(() => {
      const err = chrome.runtime.lastError;
      port = null;
      portHost = null;
      config.cache = null;
      const reason = err && err.message ? err.message : 'host disconnected';
      if (onPortError) onPortError(new Error(reason));
    });

    return port;
  }

  function dropPort(why) {
    if (!port) return;
    try { port.disconnect(); } catch (_) {}
    port = null;
    portHost = null;
    if (why) console.log(TAG, 'port closed —', why);
  }

  /**
   * Run `task` with exclusive use of the port.
   *
   * Every native operation goes through here. Serialising is not politeness:
   * the host reads one framed message at a time from a single stdin, and two
   * concurrent uploads would interleave their chunks into each other's files.
   */
  function serial(hostName, task) {
    const run = chain.then(() => new Promise((resolve, reject) => {
      let settled = false;
      let timer = null;

      // Restart the idle clock. Called for every frame the host sends, and by
      // the task itself while it is streaming bytes up — that direction is
      // silent from the host's side and would otherwise look like a stall.
      const bump = () => {
        if (settled) return;
        clearTimeout(timer);
        timer = setTimeout(() => {
          // The host is still holding a temp file and may still be working on
          // it. Its answer can no longer reach anyone, and leaving the port up
          // would let that dead job's chunks land in the middle of the next
          // one, so the connection goes with it.
          fail(new Error('the local host went quiet — nothing for ' +
            Math.round(IDLE_TIMEOUT_MS / 1000) + 's'));
          // After fail(), so the disconnect cannot overwrite the reason with a
          // vaguer "host disconnected".
          dropPort('job went silent');
        }, IDLE_TIMEOUT_MS);
      };

      const finish = () => {
        clearTimeout(timer);
        onPortError = null;
        activeHandlers = null;
        bumpIdle = null;
      };
      const ok = (v) => { if (!settled) { settled = true; finish(); resolve(v); } };
      const fail = (e) => { if (!settled) { settled = true; finish(); reject(e); } };

      bumpIdle = bump;
      bump();
      onPortError = fail;

      Promise.resolve().then(() => task(ensurePort(hostName), bump)).then(ok, fail);
    }));

    // The chain must survive a failed job, or one dead host wedges every later
    // one behind a rejected promise.
    chain = run.catch(() => {});
    return run;
  }

  /** Resolve on the next message with this id and type; reject on its error. */
  function expect(id, type) {
    return new Promise((resolve, reject) => {
      activeHandlers = {
        onMessage(m) {
          if (!m || m.id !== id) return;
          if (m.type === type) resolve(m);
          else if (m.type === 'error') reject(new Error(m.message || 'host error'));
        }
      };
    });
  }

  // ---- config / health ---------------------------------------------------

  /**
   * Ask the host what it will accept. Also the health check — a reply at all
   * proves the exe is installed, registered for this extension id, and running.
   */
  async function config({ force = false, hostName } = {}) {
    const opts = await options();
    const host = hostName || opts.hostName;

    const hit = config.cache;
    if (!force && hit && hit.host === host && Date.now() - hit.at < CONFIG_TTL_MS) {
      return hit.value;
    }

    let value;
    try {
      value = await serial(host, async (p) => {
        const id = `cfg-${Date.now()}`;
        const wait = expect(id, 'config');
        p.postMessage({ type: 'config', id });
        const r = await wait;
        return {
          ok: true,
          host,
          capabilities: Array.isArray(r.capabilities) ? r.capabilities : [],
          maxSizeBytes: typeof r.maxSizeBytes === 'number' ? r.maxSizeBytes : null,
          modes: Array.isArray(r.modes) && r.modes.length ? r.modes : MODES.slice()
        };
      });
    } catch (error) {
      value = { ok: false, host, error: describe(error) };
    }

    config.cache = { host, at: Date.now(), value };
    publishMaxSize(value.ok ? value.maxSizeBytes : null);
    return value;
  }
  config.cache = null;

  // Only written when it CHANGES: this runs on every scan, and a storage write
  // per upload would wake every storage listener in the extension for nothing.
  let publishedMax = undefined;
  function publishMaxSize(bytes) {
    const next = typeof bytes === 'number' && bytes > 0 ? bytes : 0;
    if (next === publishedMax) return;
    publishedMax = next;
    try { chrome.storage.local.set({ [MAX_KEY]: next }); } catch (_) {}
  }

  // Chrome's disconnect reason for an unregistered host is not obvious to
  // anyone who has not read the native-messaging docs, so say what to do.
  function describe(error) {
    const raw = String((error && error.message) || error || 'unknown error');
    if (/not found|forbidden/i.test(raw)) {
      return `${raw} — register the host for this extension id ` +
        '(aidlp-sanitizer/install/install-windows.ps1)';
    }
    if (/native host has exited|error when communicating/i.test(raw)) {
      // The host aborts on an unhandled panic, so "exited" usually means it
      // crashed on this particular file rather than that it is misconfigured.
      // Its log is the only place that says which, so point at it.
      return `${raw} — the local host stopped. Check its log ` +
        '(aidlp-host.log next to the exe) and that patterns.json is beside it';
    }
    return raw;
  }

  // ---- the sanitize round-trip -------------------------------------------

  /**
   * Upload -> redact -> collect. Returns the cleaned bytes in memory.
   *
   * `onProgress({phase, sent, total, received, resultSize})` is optional and is
   * what drives the job list in the popup.
   */
  async function sanitize({
    blob, name, mode, includeKeywords, onUnsupported, archiveUnsupported, hostName, onProgress, imageProtection, policies
  }) {
    const opts = await options();
    const host = hostName || opts.hostName;
    const size = blob.size;
    const report = typeof onProgress === 'function' ? onProgress : () => {};

    // Resolved once, and reported back with the result: what the host DID to
    // each value ('remove' deletes it, the other three substitute something)
    // decides how the action is described to the user, so the caller cannot be
    // left to guess which mode was in force.
    const useMode = MODES.includes(mode) ? mode : opts.mode;

    return serial(host, async (p, touch) => {
      const deadline = imageProtection ? setTimeout(() => dropPort('Image scan exceeded 90 seconds'), 90000) : null;
      try {
      const id = `job-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;

      // 1) announce the file and wait for the host to open its temp file
      report({ phase: 'uploading', sent: 0, total: size });
      const ready = expect(id, 'upload_ready');
      const beginMsg = {
        imageProtection: !!imageProtection,
        type: 'upload_begin',
        id,
        name,
        size,
        mode: useMode,
        includeKeywords: includeKeywords === undefined ? opts.includeKeywords : !!includeKeywords,
        onUnsupported: ON_UNSUPPORTED.includes(onUnsupported) ? onUnsupported : opts.onUnsupported,
        archiveUnsupported: ARCHIVE_UNSUPPORTED.includes(archiveUnsupported)
          ? archiveUnsupported
          : opts.archiveUnsupported
      };
      if (Array.isArray(policies)) beginMsg.policies = policies;
      p.postMessage(beginMsg);
      await ready;

      // 2) stream the bytes up
      //
      // Chunks get no reply, but an `error` here (over the size cap, disk full)
      // MUST still surface — swallowing it leaves upload_end waiting for a
      // result the host is never going to send.
      let chunkError = null;
      activeHandlers = {
        onMessage(m) {
          if (m && m.id === id && m.type === 'error') chunkError = new Error(m.message || 'host error');
        }
      };

      let offset = 0;
      while (offset < size) {
        if (chunkError) throw chunkError;
        const slice = blob.slice(offset, Math.min(offset + UPLOAD_CHUNK, size));
        const data = await blobToBase64(slice);
        p.postMessage({ type: 'upload_chunk', id, data });
        offset += slice.size;
        // Nothing comes back during the upload, so the idle clock has to be
        // wound by hand here or a big file times out on its way up.
        touch();
        report({ phase: 'uploading', sent: offset, total: size });
        await yieldToLoop();
      }
      if (chunkError) throw chunkError;

      // 3) the host redacts in-process, then announces the result
      //
      // This is the long leg — minutes on a large PDF — and the only traffic on
      // it is the host's `progress` beat. Passing that beat on is what keeps
      // every clock above this one (the popup's, the page's upload gate, and
      // the service worker's own idle timer) from concluding the host died.
      report({ phase: 'sanitizing', sent: size, total: size, elapsedMs: 0 });
      const begin = new Promise((resolve, reject) => {
        activeHandlers = {
          onMessage(m) {
            if (!m || m.id !== id) return;
            if (m.type === 'progress') {
              report({
                phase: 'sanitizing', sent: size, total: size,
                elapsedMs: typeof m.elapsedMs === 'number' ? m.elapsedMs : 0
              });
            } else if (m.type === 'result_begin') resolve(m);
            else if (m.type === 'error') reject(new Error(m.message || 'host error'));
          }
        };
      });
      p.postMessage({ type: 'upload_end', id });
      const head = await begin;

      const resultSize = head.size || 0;
      const note = head.note || '';

      // Archive entries the host left byte-for-byte alone. Older hosts do not
      // send the field; an absent list is not the same as an empty one, but
      // there is nothing better to show, and the note still carries the text.
      const skipped = Array.isArray(head.skipped)
        ? head.skipped
          .filter((s) => s && s.name)
          .map((s) => ({ name: String(s.name), reason: String(s.reason || 'could not be scanned') }))
        : [];

      // `supported` / `copied` are newer host fields. Fall back to the note
      // text so an older exe still reports a pass-through honestly instead of
      // looking like a clean scan.
      const copied = head.copied === true ||
        (head.copied === undefined && /copied through unchanged/i.test(note));
      const supported = head.supported === false
        ? false
        : head.supported === true
          ? true
          : !/not redactable/i.test(note);

      // 4) collect the streamed copy
      report({ phase: 'receiving', received: 0, resultSize });
      const parts = [];
      let received = 0;
      await new Promise((resolve, reject) => {
        activeHandlers = {
          onMessage(m) {
            if (!m || m.id !== id) return;
            if (m.type === 'result_chunk') {
              const bytes = base64ToBytes(m.data);
              parts.push(bytes);
              received += bytes.length;
              report({ phase: 'receiving', received, resultSize });
            } else if (m.type === 'result_end') {
              resolve();
            } else if (m.type === 'error') {
              reject(new Error(m.message || 'host error'));
            }
          }
        };
      });

      if (received !== resultSize) throw new Error('Truncated sanitized file');
      const bytes = concat(parts, received);
      const matchedDetectors = Array.isArray(head.matchedDetectors)
        ? head.matchedDetectors.map(String)
        : [];
      const documentCategory = typeof head.documentCategory === 'string' && head.documentCategory
        ? head.documentCategory
        : null;
      const documentConfidence = typeof head.documentConfidence === 'number'
        ? head.documentConfidence
        : null;
      return {
        ok: true,
        name: head.image?.outputName || name,
        image: head.image || null,
        mode: useMode,
        redactions: typeof head.redactions === 'number' ? head.redactions : 0,
        note,
        skipped,
        matchedDetectors,
        documentCategory,
        documentConfidence,
        supported,
        copied,
        size: bytes.length,
        bytes
      };
      } finally { if (deadline) clearTimeout(deadline); }
    });
  }

  // ---- prompt text -------------------------------------------------------
  //
  // Prompt text is scanned HERE, on this machine, by the same host. It used to
  // be POSTed to the DLP server, which put every prompt on the network — the
  // opposite of what an endpoint DLP tool is for. The host answers in the
  // shape /api/text did, so nothing downstream had to change.
  //
  // Text gets its OWN port, separate from the file port above. The file port
  // is serialised and a single PDF can hold it for minutes; a prompt waiting
  // behind that would sit on the submit gate until it timed out. A second
  // connectNative is a second host process, so the two never share a pipe.
  //
  // Requests are matched by id rather than serialised: each scan is one
  // message out and one message back, and the host answers them in order.

  // Well inside the content script's submit hold, so a wedged host is
  // reported as a failed scan (and failOpen decides) rather than as a gate
  // that simply timed out with no reason given. It must stay BELOW that hold.
  // The local LLM does not need more: the host caps its model call at
  // llm.timeoutMs (4s by default) and then answers from regex, so a scan
  // with the model stuck still comes back in about 4.1s.
  const TEXT_TIMEOUT_MS = 8000;
  // Until a host process has answered once it may still be loading its models.
  // It gives that its own budget (12s, then the 5s scan limit) and reports a
  // failure itself, so wait long enough to hear it.
  const TEXT_COLD_TIMEOUT_MS = 20000;

  let textPort = null;
  let textPortHost = null;
  let textPortAnswered = false;
  let textSeq = 0;
  const textPending = new Map();   // id -> { resolve, reject, timer }

  function settleText(id, fn, value) {
    const p = textPending.get(id);
    if (!p) return;
    textPending.delete(id);
    clearTimeout(p.timer);
    p[fn](value);
  }

  function failAllText(error) {
    for (const id of [...textPending.keys()]) settleText(id, 'reject', error);
  }

  function ensureTextPort(hostName) {
    if (textPort && textPortHost === hostName) return textPort;
    if (textPort) dropTextPort('host name changed');

    const p = chrome.runtime.connectNative(hostName);
    textPort = p;
    textPortHost = hostName;
    textPortAnswered = false;

    p.onMessage.addListener((m) => {
      if (!m || m.id === undefined || m.id === null) return;
      if (m.type === 'scan_text') {
        if (textPort === p) textPortAnswered = true;
        if (Array.isArray(m.matches)) {
          for (const match of m.matches) {
            if (!match.source) match.source = 'regex';
          }
        }
        if (!m.llm) {
          m.llm = { status: 'disabled' };
        }
        settleText(m.id, 'resolve', m);
      } else if (m.type === 'error') {
        settleText(m.id, 'reject', new Error(m.message || 'host error'));
      }
    });
    p.onDisconnect.addListener(() => {
      const err = chrome.runtime.lastError;
      // Only clear the slot if it is still ours: a host-name change may have
      // opened a new port already.
      if (textPort === p) { textPort = null; textPortHost = null; }
      failAllText(new Error(err && err.message ? err.message : 'host disconnected'));
    });
    return p;
  }

  function dropTextPort(why) {
    if (!textPort) return;
    const p = textPort;
    textPort = null;
    textPortHost = null;
    try { p.disconnect(); } catch (_) {}
    failAllText(new Error(`the local host connection was closed (${why})`));
    console.log(TAG, 'text port closed —', why);
  }

  /**
   * Start the text host without scanning anything; it loads its models as it
   * starts. Never throws: a host that cannot start is reported by the first
   * real scan, which is the one that has to be held.
   */
  async function warmText() {
    try {
      ensureTextPort((await options()).hostName);
    } catch (error) {
      console.log(TAG, 'could not start the local host early —', describe(error));
    }
  }

  /**
   * Scan one prompt on this machine.
   *
   * Resolves with the host's /api/text-shaped answer; rejects with a readable
   * reason (host missing, too old, crashed, timed out). Never falls back to the
   * DLP server — sending the prompt off the machine is exactly what this path
   * exists to stop, so a broken host is a failed scan and policy decides.
   */
  async function scanText({ text, tool, event, policies, hostName } = {}) {
    if (typeof text !== 'string') throw new Error('scanText needs the prompt text');
    const opts = await options();
    const host = hostName || opts.hostName;
    const id = `txt-${Date.now()}-${++textSeq}`;

    return new Promise((resolve, reject) => {
      let p;
      try {
        p = ensureTextPort(host);
      } catch (error) {
        return reject(new Error(describe(error)));
      }

      const limit = textPortAnswered ? TEXT_TIMEOUT_MS : TEXT_COLD_TIMEOUT_MS;
      const timer = setTimeout(() => {
        settleText(id, 'reject', new Error(
          `the local host did not answer within ${limit / 1000}s`));
      }, limit);

      textPending.set(id, {
        resolve,
        // Every rejection goes through describe(), so "host not found" arrives
        // with the instruction to register it, wherever it was raised.
        reject: (error) => reject(new Error(describe(error))),
        timer
      });

      try {
        p.postMessage({
          type: 'scan_text',
          id,
          tool: tool || 'unknown',
          event: event || 'unknown',
          text,
          policies: Array.isArray(policies) ? policies : []
        });
      } catch (error) {
        settleText(id, 'reject', error);
      }
    });
  }

  // ---- the gate's entry point --------------------------------------------

  /**
   * Scan one file with the local host and answer in the shape content.js's
   * upload gate already understands.
   *
   * The interesting field is `sanitized`: when the host found something, this
   * carries the cleaned copy, so the gate can offer to upload THAT instead of
   * refusing the upload outright.
   *
   * A file the host could not rewrite comes back `ok:false, unscanned:true` —
   * never `danger:false`. "Nothing was redacted" and "nothing was inspected"
   * look identical in the redaction count, and reporting the second as clean
   * would quietly disable the onUnscannable policy.
   */
  async function scanBlob(blob, meta, onProgress) {
    const name = (meta && meta.name) || 'upload.bin';
    const fail = (error, extra) => Object.assign(
      { ok: false, kind: 'file', engine: 'native', name, error }, extra || {}
    );

    if (!blob || !blob.size) return fail('unscanned (the file arrived empty)', { unscanned: true });

    const cfg = await config();
    if (!cfg.ok) return fail(`local host unavailable: ${cfg.error}`, { unscanned: true });

    if (cfg.maxSizeBytes != null && blob.size > cfg.maxSizeBytes) {
      return fail(
        `too large for the local host (${blob.size} > ${cfg.maxSizeBytes} bytes)`,
        { unscanned: true }
      );
    }

    try {
      if (meta?.imageProtection && !cfg.capabilities?.includes('image_ocr_v1')) return fail('Update the native host to enable image protection', {unscanned:true});
      const out = await sanitize({ blob, name, onProgress, imageProtection:meta?.imageProtection, policies:meta?.policies });
      if (meta?.imageProtection && !out.image?.scanComplete) return fail('Incomplete image scan', {unscanned:true});

      if (out.copied || !out.supported) {
        // The host either refused (it would have thrown) or copied the original
        // through untouched because onUnsupported is 'copy'. Either way nothing
        // was actually inspected.
        return fail(`unscanned (${out.note || 'format not redactable'})`, { unscanned: true });
      }

      const danger = out.redactions > 0;
      console.log(`${TAG} "${name}" sanitized locally -> ${out.redactions} redaction(s)`);

      return {
        ok: true,
        kind: 'file',
        engine: 'native',
        name,
        danger,
        // Which of mask / label / hash / remove ran. The gate needs it to say
        // truthfully what happened: only 'remove' deleted anything.
        mode: out.mode,
        // Distinguishes this from the API engine's malware verdict. Both mean
        // "do not upload as-is", but only one of them can be fixed by sending
        // the cleaned copy instead.
        category: 'Sensitive file',
        imageProtection: !!out.image,
        scanComplete: out.image?.scanComplete === true,
        warningCount: out.image?.warningCount || 0,
        redactions: out.redactions,
        note: out.note,
        matchedDetectors: out.matchedDetectors || [],
        documentCategory: out.documentCategory || null,
        documentConfidence: out.documentConfidence ?? null,
        // Archive entries that went up untouched. Carried even when nothing
        // was redacted, because "we found nothing" and "we could not look"
        // are different answers and the gate has to tell them apart.
        skipped: out.skipped || [],
        // The raw bytes, not base64: background.js slices them into their own
        // messages on the way back to the page, so encoding the whole file here
        // would build the very string that streaming exists to avoid.
        sanitized: (danger || out.image)
          ? {
            name: out.name,
            mimeType: out.image?.mimeType || (meta && meta.mimeType) || mimeForName(name),
            size: out.size,
            bytes: out.bytes
          }
          : null
      };
    } catch (error) {
      const why = describe(error);
      console.warn(`${TAG} could not sanitize "${name}":`, why);
      // A refusal ("Cannot safely sanitize '.png' ...") is a deliberate
      // fail-closed from the host, not a transport failure — but from the
      // gate's point of view both mean the same thing: no verdict.
      return fail(why, { unscanned: true });
    }
  }

  // ---- standalone sanitize jobs (the popup's own panel) -------------------
  //
  // Same round-trip, but the cleaned file is SAVED rather than re-attached.
  // The popup hands over a ticket and may close immediately; the worker owns
  // the job from there, which is the point of running it here.

  const jobs = new Map();
  let restored = false;

  async function restoreJobs() {
    if (restored) return;
    restored = true;
    try {
      const saved = (await chrome.storage.session.get(JOBS_KEY))[JOBS_KEY];
      for (const j of saved || []) {
        // A job that was mid-flight when the worker was killed cannot be
        // resumed — the host's temp file went with it. Say so rather than
        // leaving a progress bar that will never move.
        if (!['done', 'error'].includes(j.phase)) { j.phase = 'error'; j.error = 'interrupted'; }
        jobs.set(j.id, j);
      }
    } catch (_) {}
  }

  const pub = (j) => ({
    id: j.id, name: j.name, size: j.size, mode: j.mode,
    transferred: j.transferred, resultSize: j.resultSize, received: j.received,
    // How long the host has been redacting. The bar cannot move during that
    // leg — the host does not know how far along it is — so the elapsed count
    // is the only thing telling the user the job is alive.
    elapsedMs: j.elapsedMs,
    redactions: j.redactions, note: j.note, skipped: j.skipped || [],
    phase: j.phase, error: j.error, savedAs: j.savedAs
  });

  function persist() {
    try {
      chrome.storage.session.set({ [JOBS_KEY]: [...jobs.values()].map(pub) }).catch(() => {});
    } catch (_) {}
  }

  function progress(job) {
    persist();
    try {
      // Nobody may be listening — the popup is allowed to close mid-job.
      chrome.runtime
        .sendMessage({ target: 'aidlp-popup', type: 'nativeJob', job: pub(job) })
        .catch(() => {});
    } catch (_) {}
  }

  async function listJobs() {
    await restoreJobs();
    return [...jobs.values()].map(pub);
  }

  async function clearDone() {
    await restoreJobs();
    for (const [id, j] of jobs) if (j.phase === 'done' || j.phase === 'error') jobs.delete(id);
    persist();
    return { ok: true };
  }

  /** Queue a job whose bytes the popup already parked in IndexedDB. */
  async function startJob(ticket) {
    await restoreJobs();
    const opts = await options();

    const job = {
      id: ticket.jobId,
      name: ticket.name || 'upload.bin',
      size: ticket.size || 0,
      mode: MODES.includes(ticket.mode) ? ticket.mode : opts.mode,
      includeKeywords: !!ticket.includeKeywords,
      onUnsupported: ON_UNSUPPORTED.includes(ticket.onUnsupported)
        ? ticket.onUnsupported
        : opts.onUnsupported,
      archiveUnsupported: ARCHIVE_UNSUPPORTED.includes(ticket.archiveUnsupported)
        ? ticket.archiveUnsupported
        : opts.archiveUnsupported,
      transferred: 0, resultSize: 0, received: 0, elapsedMs: 0,
      redactions: null, note: '', skipped: [], phase: 'queued', savedAs: null
    };
    jobs.set(job.id, job);
    persist();

    runJob(job).then(
      () => { job.phase = 'done'; progress(job); },
      (e) => { job.phase = 'error'; job.error = describe(e); progress(job); }
    );

    return { ok: true, jobId: job.id };
  }

  async function runJob(job) {
    const blob = await idbGet(STORE_UP, job.id);
    if (!blob) throw new Error('the picked file is no longer in IndexedDB');

    try {
      const out = await sanitize({
        blob,
        name: job.name,
        mode: job.mode,
        includeKeywords: job.includeKeywords,
        onUnsupported: job.onUnsupported,
        archiveUnsupported: job.archiveUnsupported,
        onProgress: (p) => {
          job.phase = p.phase;
          if (p.elapsedMs !== undefined) job.elapsedMs = p.elapsedMs;
          if (p.sent !== undefined) job.transferred = p.sent;
          if (p.resultSize !== undefined) job.resultSize = p.resultSize;
          if (p.received !== undefined) job.received = p.received;
          progress(job);
        }
      });

      job.redactions = out.redactions;
      job.note = out.note;
      job.skipped = out.skipped || [];
      job.phase = 'saving';
      progress(job);

      const filename = `sanitized-${safeFileName(out.name)}`;
      await save(job.id, new Blob([out.bytes], { type: out.image?.mimeType || mimeForName(out.name) }), filename);
      job.savedAs = filename;
    } finally {
      await idbDelete(STORE_UP, job.id).catch(() => {});
    }
  }

  /**
   * Save a Blob to disk.
   *
   * A service worker has no URL.createObjectURL, so the blob goes through
   * IndexedDB to an offscreen document that mints the URL for us. The MIME type
   * matters: chrome.downloads sniffs a typeless blob and "corrects" the
   * extension, which is how a sanitized .docx ends up saved as .txt.
   */
  async function save(key, blob, filename) {
    await idbPut(STORE_DOWN, key, blob);
    let url = null;
    try {
      url = await offscreen({ cmd: 'make-url', key });
      await download(url, filename);
    } finally {
      if (url) await offscreen({ cmd: 'revoke', url }).catch(() => {});
      await idbDelete(STORE_DOWN, key).catch(() => {});
      await maybeCloseOffscreen();
    }
  }

  async function ensureOffscreen() {
    if (!(await chrome.offscreen.hasDocument())) {
      await chrome.offscreen.createDocument({
        url: 'offscreen.html',
        reasons: ['BLOBS'],
        justification: 'Mint object URLs so sanitized files can be saved (workers cannot).'
      });
    }
  }

  async function offscreen(message) {
    await ensureOffscreen();
    const res = await chrome.runtime.sendMessage({ target: 'aidlp-offscreen', ...message });
    if (res && res.error) throw new Error(res.error);
    return res && res.url;
  }

  async function maybeCloseOffscreen() {
    const busy = [...jobs.values()].some((j) => j.phase === 'saving');
    if (busy) return;
    try {
      if (await chrome.offscreen.hasDocument()) await chrome.offscreen.closeDocument();
    } catch (_) {}
  }

  function download(url, filename) {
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
            reject(new Error('the download was interrupted'));
          }
        };
        chrome.downloads.onChanged.addListener(onChanged);
      });
    });
  }

  // ---- bytes -------------------------------------------------------------

  function blobToBase64(blob) {
    // arrayBuffer + btoa, because FileReader does not exist in a worker.
    return blob.arrayBuffer().then((buf) => bytesToBase64(new Uint8Array(buf)));
  }

  function bytesToBase64(bytes) {
    let bin = '';
    const CH = 0x8000;      // fromCharCode.apply blows the stack past ~100k args
    for (let i = 0; i < bytes.length; i += CH) {
      bin += String.fromCharCode.apply(null, bytes.subarray(i, i + CH));
    }
    return btoa(bin);
  }

  function base64ToBytes(b64) {
    const bin = atob(b64 || '');
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function concat(parts, total) {
    const out = new Uint8Array(total);
    let at = 0;
    for (const p of parts) { out.set(p, at); at += p.length; }
    return out;
  }

  // Keep the worker's event loop turning between chunks so port messages and
  // progress broadcasts are not starved by a big upload.
  const yieldToLoop = () => new Promise((r) => setTimeout(r, 0));

  // chrome.downloads rejects a filename with a path separator or a leading dot.
  function safeFileName(name) {
    return String(name || 'file').replace(/[\\/:*?"<>|]/g, '_').replace(/^\.+/, '') || 'file';
  }

  function mimeForName(name) {
    const ext = (String(name).split('.').pop() || '').toLowerCase();
    const map = {
      pdf: 'application/pdf',
      txt: 'text/plain', csv: 'text/csv', tsv: 'text/tab-separated-values',
      log: 'text/plain', json: 'application/json', xml: 'application/xml',
      html: 'text/html', htm: 'text/html', md: 'text/markdown',
      yaml: 'text/yaml', yml: 'text/yaml', sql: 'application/sql',
      zip: 'application/zip',
      docx: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
      xlsx: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
      pptx: 'application/vnd.openxmlformats-officedocument.presentationml.presentation',
      odt: 'application/vnd.oasis.opendocument.text',
      ods: 'application/vnd.oasis.opendocument.spreadsheet',
      odp: 'application/vnd.oasis.opendocument.presentation'
    };
    return map[ext] || 'application/octet-stream';
  }

  // ---- IndexedDB ---------------------------------------------------------
  // The popup and the worker share an origin, so this is the hand-off for
  // bytes: chrome.runtime messaging is JSON-only, and pushing a 10 MB base64
  // string through it for every job would be wasteful where a Blob will do.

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

  // ---- exports -----------------------------------------------------------

  globalThis.AIDLP_NATIVE = {
    DEFAULT_HOST,
    ENGINE_KEY,
    NATIVE_KEY,
    MAX_KEY,
    ENGINES,
    MODES,
    ON_UNSUPPORTED,
    NATIVE_DEFAULTS,
    DB_NAME,
    STORE_UP,
    STORE_DOWN,
    engine,
    options,
    config,
    scanText,
    warmText,
    scanBlob,
    sanitize,
    startJob,
    listJobs,
    clearDone
  };
})();
