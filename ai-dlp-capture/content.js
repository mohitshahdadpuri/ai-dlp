/**
 * AI DLP Capture POC — detect, scan, and GATE (RND-310)
 * ===========================================================================
 * Nothing sensitive leaves the browser:
 *
 *   - Typing is scanned continuously (debounced), so a verdict is usually
 *     already in hand by the time the user hits send.
 *   - Enter / Send is swallowed in the capture phase, held until every scan is
 *     in, then replayed if clean. Sensitive spans are stripped instead.
 *   - Files are taken out of the page before the site's uploader sees them,
 *     scanned, and only handed back if clean.
 *
 * Site-specific knowledge lives ONLY in adapters.js. Every DOM lookup here goes
 * through the shadow-DOM-safe helpers so this works on web-component UIs too.
 *
 * NOTE ON SCOPE: an earlier story deliberately excluded blocking, redaction,
 * inline UX and response handling. That was reversed — all four are in scope
 * again and are implemented below.
 */
(function boot(policySite) {
  'use strict';

  // ---- switches ----------------------------------------------------------
  const DEBUG = false;          // counter badge + prompt text in the console
  const SHOW_STATUS_UI = true;  // the spinner/blocked pill shown to the user

  // Hold budgets. Files get longer: reading bytes + upload + a virus scan.
  const INPUT_DEBOUNCE_MS = 1000;
  // Longer than native.js waits for a host that is still loading its models, so
  // the host's own answer arrives before the gate gives up.
  const SUBMIT_GATE_TIMEOUT_MS = 22 * 1000;
  // A text paste at least this long is held and scanned BEFORE the page sees
  // it. Some tools turn a long paste into an attachment instead of putting it
  // in the box — Claude does from about 4,000 characters (measured) — and an
  // attachment is invisible to both the typing scan and the submit gate, which
  // only read the box. 2,000 sits well below every threshold seen so far; an
  // adapter can set its own `pasteHoldChars`.
  const PASTE_HOLD_CHARS = 2000;
  // How long a held paste may wait for its verdict. Long text goes through the
  // local model, which is slower than a short prompt.
  const PASTE_GATE_TIMEOUT_MS = 22 * 1000;
  // A held send says "Still checking on device…" once it has waited this long.
  const GATE_SLOW_NOTICE_MS = 1500;
  // File budgets are IDLE budgets, not deadlines: the clock restarts on every
  // byte and every progress beat from the worker. A deadline is the wrong shape
  // here — it cannot tell a wedged scanner from a slow one, so it has to guess,
  // and a wrong guess on a big file releases the original unscanned at the
  // exact moment the scanner was about to come back with a verdict.
  const UPLOAD_GATE_TIMEOUT_MS = 30 * 1000;
  // The local engine does not score a file, it REWRITES it — unzipping an
  // archive or rebuilding a PDF's text layer takes real minutes on a large one.
  // The host beats every 5 s while it works, so this only ever fires on a host
  // that has genuinely stopped talking.
  const UPLOAD_GATE_TIMEOUT_NATIVE_MS = 120 * 1000;

  // Scanner unreachable, or too slow: let it through or refuse? That is the
  // console's call (policy failOpen for prompts, files.onUnscannable for
  // uploads), not a constant here. A constant `true` here used to send the
  // prompt on every timeout whatever the policy said.
  function allowSendOnScanFailure() {
    try { return POLICY.get().failOpen === true; } catch (_) { return false; }
  }
  function allowUploadOnScanFailure() {
    try { return POLICY.get().files.onUnscannable === 'allow'; } catch (_) { return false; }
  }

  const VERDICT_TTL_MS = 30 * 1000;         // reuse a typing verdict for this long
  // What the DLP SERVER will look at: the same 20 MB it accepts, so a larger
  // file is not uploaded only to be refused (K-2). The local engine advertises
  // its own cap and is not bound by this one — see sizeCapFor().
  const MAX_FILE_BYTES = 20 * 1024 * 1024;
  // The local host's default cap (maxSizeMb 500), assumed until it reports its
  // own. A host set lower refuses the file itself.
  const NATIVE_DEFAULT_MAX_BYTES = 500 * 1024 * 1024;
  const FILE_DEDUP_MS = 1500;
  // How long to wait for the page to show an attachment before deciding the
  // hand-back silently failed and trying another route. A site that accepts a
  // file renders its chip from a state update, so this is already generous —
  // and the whole ladder has to fit inside the user's patience, not just one
  // rung of it.
  const REATTACH_CONFIRM_MS = 1500;
  const REATTACH_POLL_MS = 150;
  const SUPPRESS_INPUT_MS = 200;
  // How often an open review checks that its prompt is still in the box.
  const REVIEW_CHECK_MS = 300;

  // File bytes travel to the worker over a port, a slice at a time, so nothing
  // has to hold the whole file as one base64 string. 4 MB keeps each message
  // well inside what extension messaging is comfortable with.
  const FILE_SCAN_PORT = 'aidlp-file-scan';
  const TRANSFER_CHUNK = 4 * 1024 * 1024;

  const TAG = '[AI-DLP]';
  const log = (...a) => { if (DEBUG) console.log(`%c${TAG}`, 'color:#10a37f;font-weight:bold', ...a); };
  const info = (...a) => console.log(TAG, ...a);
  const warn = (...a) => console.warn(TAG, ...a);
  const truncate = (s) => JSON.stringify((s || '').slice(0, 80));

  /**
   * The policy's entry for this host, or null.
   *
   * Read straight out of storage rather than through POLICY.load(), because
   * this runs before the policy engine is known to be here at all, and the
   * answer decides whether any of the rest starts.
   */
  function siteFromPolicy(host) {
    return new Promise((resolve) => {
      let settled = false;
      const finish = (v) => { if (!settled) { settled = true; resolve(v); } };
      try {
        // Callback form, like every other storage read in the content scripts.
        chrome.storage.local.get(['aidlp_policy'], (res) => {
          const sites = res && res.aidlp_policy && res.aidlp_policy.sites;
          if (!Array.isArray(sites)) return finish(null);
          const want = String(host || '').toLowerCase();
          for (const entry of sites) {
            const site = typeof entry === 'string' ? { host: entry } : (entry || {});
            if (String(site.host || '').toLowerCase() === want) return finish(site);
          }
          finish(null);
        });
      } catch (_) {
        finish(null);              // no storage access
      }
    });
  }

  // ---- which site are we on? --------------------------------------------
  //
  // A shipped adapter wins. Failing that, this script is only running here
  // because the policy's `sites` list had the worker register it — so ask the
  // policy and build a generic adapter from what it says.
  //
  // The policy is checked here rather than inferred from the fact of having
  // been injected. Two independent gates: a content script that ends up
  // somewhere unexpected still does nothing, which is the property the manifest
  // allowlist used to provide on its own.
  const ADAPTER = (globalThis.AIDLP_ADAPTERS
    && (globalThis.AIDLP_ADAPTERS.resolve(location)
      || (policySite ? globalThis.AIDLP_ADAPTERS.generic(policySite) : null)))
    || null;

  if (!ADAPTER) {
    // Nothing above this point has registered a listener, so coming back in
    // through boot() cannot double-attach anything.
    if (!policySite) {
      siteFromPolicy(location.hostname).then((site) => { if (site) boot(site); });
    }
    log('no adapter for', location.hostname, '— extension inert');
    return;
  }

  if (ADAPTER.fromPolicy) {
    info(`gating ${ADAPTER.label} (${location.hostname}) — added by policy, not built in`);
  }

  const POLICY = globalThis.AIDLP_POLICY;
  if (!POLICY) {
    warn('policy engine missing — check the manifest js order (policy.js must load before content.js)');
    return;
  }

  // ---- when the selectors miss ---------------------------------------------
  // adapters.js names each composer and send button by selector, and vendors
  // rename their markup often. discovery.js finds them the way a person would
  // when every selector misses; what it finds is remembered per host, so the
  // next visit tries that selector before scoring the page again.
  const OWN_UI_SEL = '#__aidlp_console__, #__ai_dlp_status__';
  const DISCOVERED_KEY = 'aidlp_discovered';
  const DISCOVERED_MAX_HOSTS = 50;
  const DISCOVERY = globalThis.AIDLP_DISCOVERY
    ? globalThis.AIDLP_DISCOVERY.create({
      doc: document,
      win: window,
      label: ADAPTER.label,
      queryAll: (sels) => deepQueryAllOf(sels),
      isOwnUi: (el) => !!closestDeep(el, OWN_UI_SEL)
    })
    : null;
  const VISUAL = DISCOVERY && globalThis.AIDLP_VISUAL ? AIDLP_VISUAL.create({doc:document,win:window,discovery:DISCOVERY}) : null;
  window.addEventListener('aidlp-request-blocked', () => statusAlert('Request blocked. Edit sensitive text and retry; only supported text requests can pass.'));
  const remembered = { composer: null, sendButton: null };

  try {
    chrome.storage.local.get([DISCOVERED_KEY], (res) => {
      const entry = res && res[DISCOVERED_KEY] && res[DISCOVERED_KEY][location.hostname];
      if (!entry) return;
      if (typeof entry.composer === 'string') remembered.composer = entry.composer;
      if (typeof entry.sendButton === 'string') remembered.sendButton = entry.sendButton;
    });
  } catch (_) { /* no storage: discovery still works, just without memory */ }

  // A policy `sites` entry can name selectors for a BUILT-IN tool too, so a
  // vendor's markup change can be patched from the console without shipping a
  // new extension. They go in front of the shipped list. (A host the policy
  // added has its selectors applied when its generic adapter is built.)
  if (!ADAPTER.fromPolicy) {
    siteFromPolicy(location.hostname).then((site) => {
      if (!site) return;
      const named = (v) => (Array.isArray(v) ? v.filter((x) => typeof x === 'string' && x.trim()) : []);
      const composer = named(site.composer);
      const sendButton = named(site.sendButton);
      if (composer.length) ADAPTER.composer = composer.concat(ADAPTER.composer.filter((s) => !composer.includes(s)));
      if (sendButton.length) ADAPTER.sendButton = sendButton.concat(ADAPTER.sendButton.filter((s) => !sendButton.includes(s)));
      if (composer.length || sendButton.length) {
        info(`${ADAPTER.label}: ${composer.length + sendButton.length} selector(s) added by policy`);
      }
    });
  }

  // ---- state -------------------------------------------------------------
  const buffers = new WeakMap();
  let currentComposer = null;
  let keystrokes = 0, pastes = 0, submits = 0, uploads = 0;
  let redactions = 0, heldSubmits = 0, blockedSubmits = 0, blockedUploads = 0;

  let inputDebounceTimer = null;
  let suppressInputUntil = 0;     // ignore input events our own edits caused

  let gateInFlight = false;       // one submit gate at a time
  let replaying = false;          // true only while WE re-dispatch a cleared submit
  let bypassFileEvents = false;   // true only while WE re-inject a cleared file

  const pendingScans = new Set(); // in-flight FILE scan promises
  // Long pastes held back from the page until their verdict is in. The submit
  // gate waits for these: the text is not in the box yet, so it has nothing
  // else to go on.
  const pasteHolds = new Set();
  // Prompt text is tracked apart from files: at most ONE text scan in flight.
  // The local host answers in order and its model takes ~0.5-2.5 s, so a second
  // request for the same text doubles the wait at send, and scans of text the
  // user has since edited would queue ahead of the one that matters.
  let inflightText = null;        // { text, scan } — the one prompt-text scan running
  let rescanWanted = false;       // typing moved on while that scan ran
  const verdictCache = new Map(); // exact text -> { verdict, at }

  // ---- user override (Option A) -------------------------------------------
  // Originals the user chose to keep, where the policy's `override` lets them.
  // Memory only: never written to storage or history, and cleared once the
  // prompt they were approved for has been sent or discarded (checkReview).
  const approved = new Map();     // value -> { category, reason, at }
  // The prompt the gate last held back for sensitive content, so the review
  // card can put an original back exactly where it was.
  //   original — composer text before the gate edited it
  //   edited   — composer text after the gate's edit (and after any restore)
  //   subs     — the substitutions the gate applied
  //   findings — one per value: { value, with, category, action, override, kept }
  let held = null;
  let reviewText = '';            // composer text when the review last checked it
  let reviewPath = '';            // page the review belongs to
  let reviewTimer = null;         // runs only while something is held or approved
  const recentFiles = new Map();  // fingerprint -> { ts, promise }

  // Which engine the background will use for files, and how big a file that
  // engine will take. The gate does not choose either — the popup picks the
  // engine, the local host reports its own cap and the worker mirrors it here —
  // but the gate needs both before it reads a single byte, so they are kept as
  // a local copy rather than a round-trip per upload.
  // The keys MUST stay in step with native.js and popup.js.
  const ENGINE_KEY = 'aidlp_scan_engine';
  const NATIVE_MAX_KEY = 'aidlp_native_max';
  let fileScanEngine = 'api';
  let nativeMaxBytes = 0;                   // 0 = the host has not said yet

  const readNativeMax = (v) => (typeof v === 'number' && v > 0 ? v : 0);

  try {
    chrome.storage.local.get([ENGINE_KEY, NATIVE_MAX_KEY], (res) => {
      if (chrome.runtime.lastError || !res) return;
      if (res[ENGINE_KEY] === 'native') fileScanEngine = 'native';
      nativeMaxBytes = readNativeMax(res[NATIVE_MAX_KEY]);
    });
    chrome.storage.onChanged.addListener((changes, area) => {
      if (area !== 'local') return;
      if (changes[ENGINE_KEY]) {
        fileScanEngine = changes[ENGINE_KEY].newValue === 'native' ? 'native' : 'api';
      }
      if (changes[NATIVE_MAX_KEY]) nativeMaxBytes = readNativeMax(changes[NATIVE_MAX_KEY].newValue);
    });
  } catch (_) { /* no storage access; the API budget is the safe assumption */ }

  // =======================================================================
  // Shadow-DOM-safe DOM helpers
  // =======================================================================
  function eventTarget(e) {
    const path = typeof e.composedPath === 'function' ? e.composedPath() : null;
    return (path && path.length ? path[0] : e.target) || null;
  }

  function closestDeep(node, selector) {
    let el = node && node.nodeType === 3 ? node.parentNode : node;
    while (el) {
      if (el.nodeType === 1 && typeof el.closest === 'function') {
        const hit = el.closest(selector);
        if (hit) return hit;
      }
      const root = typeof el.getRootNode === 'function' ? el.getRootNode() : null;
      el = root && root.host ? root.host : null;
    }
    return null;
  }

  function shadowHosts(scope) {
    const out = [];
    const all = scope.querySelectorAll ? scope.querySelectorAll('*') : [];
    for (const el of all) if (el.shadowRoot) out.push(el);
    return out;
  }

  // Tries EVERY selector at this level before descending, and walks shadow
  // hosts once for the whole list rather than re-walking per selector.
  function deepQueryFirstOf(selectors, root) {
    const scope = root || document;
    for (const sel of selectors) {
      const hit = scope.querySelector ? scope.querySelector(sel) : null;
      if (hit) return hit;
    }
    for (const host of shadowHosts(scope)) {
      const hit = deepQueryFirstOf(selectors, host.shadowRoot);
      if (hit) return hit;
    }
    return null;
  }

  function deepQueryAllOf(selectors, root, out) {
    const scope = root || document;
    const acc = out || [];
    for (const sel of selectors) {
      if (!scope.querySelectorAll) continue;
      for (const el of scope.querySelectorAll(sel)) if (!acc.includes(el)) acc.push(el);
    }
    for (const host of shadowHosts(scope)) deepQueryAllOf(selectors, host.shadowRoot, acc);
    return acc;
  }

  // ---- composer ----------------------------------------------------------
  // What "actually editable" looks like, independent of any site.
  const EDITABLE_SEL = '[contenteditable="true"], [contenteditable=""], textarea, input[type="text"]';

  function resolveComposer(target) {
    if (!target) return null;

    // An adapter selector can name a WRAPPER whose text does not include the
    // editor's contents — M365 Copilot does exactly this. Tracking the wrapper
    // means buffering 2 characters while 21 are on screen, and then writing the
    // redaction to an element that isn't the editor. So when the element the
    // user is really typing into holds more text, prefer it.
    //
    // Still gated: if no selector matches, only a box discovery would itself
    // pick as the composer qualifies, so an unrelated text field elsewhere on
    // the page (a search box, a rename field) is never taken for one.
    const editable = closestDeep(target, EDITABLE_SEL);

    for (const sel of ADAPTER.composer) {
      const named = closestDeep(target, sel);
      if (!named) continue;
      if (editable && editable !== named && readText(editable).length > readText(named).length) {
        return editable;
      }
      return named;
    }
    return discoveredComposerFor(target, editable);
  }

  // The user is typing in a box no adapter selector names. Treat it as the
  // composer only if it is the remembered one, or discovery scores it as one.
  function discoveredComposerFor(target, editable) {
    if (!DISCOVERY) return null;
    const visual = VISUAL?.get();
    if (visual && (visual === target || visual.contains(target))) return visual;
    if (remembered.composer) {
      const hit = closestDeep(target, remembered.composer);
      if (hit && DISCOVERY.isComposer(hit)) return hit;
    }
    if (editable && DISCOVERY.isComposer(editable)) {
      remember('composer', editable);
      return editable;
    }
    return null;
  }

  function findComposer() {
    if (currentComposer && currentComposer.isConnected === false) currentComposer = null;
    return currentComposer || deepQueryFirstOf(ADAPTER.composer) || discoverComposer() || VISUAL?.get();
  }

  // Every adapter selector missed: the remembered selector, else score the page.
  function discoverComposer() {
    if (!DISCOVERY) return null;
    if (remembered.composer) {
      const el = safeQueryFirst(remembered.composer);
      if (el && DISCOVERY.isComposer(el)) return el;
    }
    const best = DISCOVERY.findComposer();
    if (!best) return null;
    remember('composer', best.el);
    return best.el;
  }

  // A remembered selector came out of storage; a malformed one must not throw.
  function safeQueryFirst(sel) {
    try { return deepQueryFirstOf([sel]); } catch (_) { return null; }
  }

  /**
   * Keep a selector for what discovery found, per host, so the next visit
   * finds it without scoring the page — and say so once, because a discovered
   * element is a sign adapters.js needs updating for this tool.
   */
  function remember(kind, el) {
    const sel = globalThis.AIDLP_DISCOVERY && globalThis.AIDLP_DISCOVERY.selectorFor(el);
    if (!sel || remembered[kind] === sel) return;
    remembered[kind] = sel;
    info(
      `${kind === 'composer' ? 'message box' : 'Send button'} on ${ADAPTER.label} found by discovery, ` +
      `not adapters.js — remembered as ${sel}. Add it to adapters.js or this site's policy entry to make it permanent.`
    );
    try {
      chrome.storage.local.get([DISCOVERED_KEY], (res) => {
        const all = Object.assign({}, res && res[DISCOVERED_KEY]);
        all[location.hostname] = Object.assign({}, all[location.hostname], {
          [kind]: sel, label: ADAPTER.label, at: Date.now()
        });
        // Oldest hosts out first, so the map cannot grow without bound.
        const hosts = Object.keys(all);
        if (hosts.length > DISCOVERED_MAX_HOSTS) {
          hosts.sort((a, b) => (all[a].at || 0) - (all[b].at || 0))
            .slice(0, hosts.length - DISCOVERED_MAX_HOSTS)
            .forEach((h) => delete all[h]);
        }
        chrome.storage.local.set({ [DISCOVERED_KEY]: all });
      });
    } catch (_) { /* memory is a convenience; discovery still works */ }
  }

  function readText(el) {
    if (!el) return '';
    if (el.tagName === 'TEXTAREA' || el.tagName === 'INPUT') return el.value || '';
    return el.innerText ?? el.textContent ?? '';
  }

  // For failure reports: identify the element we are treating as the composer.
  function describeComposer(el) {
    if (!el) return '(no composer)';
    const cls = typeof el.className === 'string' ? el.className.trim().split(/\s+/).slice(0, 3).join('.') : '';
    return {
      tag: el.tagName,
      id: el.id || null,
      class: cls || null,
      contentEditable: el.getAttribute && el.getAttribute('contenteditable'),
      textLength: readText(el).length,
      inShadowRoot: !!(el.getRootNode && el.getRootNode() !== document)
    };
  }

  function syncBuffer(el) {
    if (!el) return '';
    const text = readText(el);
    buffers.set(el, text);
    currentComposer = el;
    return text;
  }

  function currentText(el) {
    const live = readText(el);
    if (live && live.trim()) return live;
    if (el && buffers.has(el)) return buffers.get(el) || '';
    if (currentComposer && buffers.has(currentComposer)) return buffers.get(currentComposer) || '';
    return '';
  }

  // =======================================================================
  // Listeners — capture phase, so we are ahead of the page's own handlers.
  // =======================================================================
  document.addEventListener('input', onInput, true);
  document.addEventListener('paste', onPaste, true);
  document.addEventListener('keydown', onKeyDown, true);
  // The send happens on click, not pointerdown — all three are gated or the
  // prompt escapes through whichever one the site listens to.
  document.addEventListener('pointerdown', onSendPointer, true);
  document.addEventListener('mousedown', onSendPointer, true);
  document.addEventListener('click', onSendPointer, true);
  document.addEventListener('change', onFileChange, true);
  document.addEventListener('drop', onDrop, true);
  document.addEventListener('focusin', onFocusIn, true);

  // Our own review card has a text field (the override reason). Nothing typed
  // or clicked inside it is the user's prompt, so every handler skips it.
  function fromReview(e) {
    if (!reviewHost) return false;
    const path = typeof e.composedPath === 'function' ? e.composedPath() : [e.target];
    return path.includes(reviewHost);
  }

  function onFocusIn(e) {
    if (fromReview(e)) return;
    const el = resolveComposer(eventTarget(e));
    if (el) currentComposer = el;
  }

  // ---- typing: buffer + rolling scan ------------------------------------
  function onInput(e) {
    if (fromReview(e)) return;
    const el = resolveComposer(eventTarget(e));
    if (!el) return;

    // Our own redaction edits fire input too; don't re-scan what we just fixed.
    if (Date.now() < suppressInputUntil) {
      syncBuffer(el);
      updateBadge();
      return;
    }

    keystrokes++;
    const text = syncBuffer(el);
    checkReview();
    log(`typing → buffer ${text.length} chars`, truncate(text));

    // Scan on idle so the verdict is usually ready before the user presses
    // send — that is what makes the gate feel instant rather than laggy.
    clearTimeout(inputDebounceTimer);
    inputDebounceTimer = setTimeout(() => {
      const latest = readText(el);
      log(`idle ${INPUT_DEBOUNCE_MS}ms → prescan ${latest.length} chars`);
      prescanText(latest, 'input-idle');
    }, INPUT_DEBOUNCE_MS);

    updateBadge();
  }

  // ---- paste -------------------------------------------------------------
  function onPaste(e) {
    if (fromReview(e)) return;
    const el = resolveComposer(eventTarget(e));
    if (!el) return;
    if (bypassFileEvents) return;                     // our own re-injected paste
    // Redaction pastes the cleaned text into stubborn editors; that is our own
    // edit, not the user's, and must not be re-scanned or re-buffered.
    if (Date.now() < suppressInputUntil) return;

    pastes++;
    currentComposer = el;

    // A pasted screenshot is an upload: hold the whole paste, scan, re-inject.
    // Must happen before any text handling — preventDefault cancels both.
    const pastedFiles = gatherClipboardFiles(e.clipboardData);
    if (pastedFiles.length) {
      e.preventDefault();
      e.stopPropagation();
      if (e.stopImmediatePropagation) e.stopImmediatePropagation();
      gateFiles(pastedFiles, 'paste', (out) => replayPaste(el, out || pastedFiles));
      updateBadge();
      return;
    }

    // A long paste may never reach the box: the site can turn it into an
    // attachment the gate cannot read. Hold it, scan the clipboard text itself,
    // and only hand the page a cleaned copy.
    const pastedText = clipboardText(e.clipboardData);
    if (pastedText.length >= (ADAPTER.pasteHoldChars || PASTE_HOLD_CHARS) && protectionOn()) {
      e.preventDefault();
      e.stopPropagation();
      if (e.stopImmediatePropagation) e.stopImmediatePropagation();
      holdPaste(el, pastedText);
      updateBadge();
      return;
    }

    // A short paste lands in the box like typing does, so just refresh the
    // buffer once the browser has applied it and let the idle scan pick it up.
    setTimeout(() => {
      const text = syncBuffer(el);
      log(`paste → buffer ${text.length} chars`, truncate(text));
      prescanText(text, 'paste');
      updateBadge();
    }, 0);

    updateBadge();
  }

  // ---- long paste: hold, scan the payload, hand back a cleaned copy -------
  function clipboardText(cd) {
    try {
      return (cd && typeof cd.getData === 'function' && cd.getData('text/plain')) || '';
    } catch (_) {
      return '';
    }
  }

  // Protection switched off in the console means the paste goes straight
  // through, exactly as typing does.
  function protectionOn() {
    try { return POLICY.get().enabled !== false; } catch (_) { return true; }
  }

  function holdPaste(el, text) {
    pastes++;
    currentComposer = el;
    statusBusy('Checking pasted text on device…');

    const work = (async () => {
      let shown = null;      // final status: [text, tone] or null to just clear
      try {
        const res = await withTimeout(scanTextFor(text, 'paste-hold'), PASTE_GATE_TIMEOUT_MS);
        const verdict = res.timedOut ? { ok: false, kind: 'text', error: 'scan-timeout' } : res.value;
        const ruling = POLICY.evaluate([verdict]);

        const items = [...ruling.blocked, ...ruling.redacted, ...ruling.replaced, ...ruling.warned];
        const action = ruling.blocked.length ? 'block'
          : ruling.redacted.length ? 'redact'
            : ruling.replaced.length ? 'replace'
              : ruling.warned.length ? 'warn' : 'allow';

        // A blocked finding means the text does not go in at all. Unlike a
        // prompt in the box there is nothing for the user to edit: the page
        // never received it.
        if (ruling.blocked.length) {
          recordAction({ tool: ADAPTER.id, event: 'paste', action, items, detail: 'paste refused', sent: false });
          shown = [`Paste blocked — ${describeItems(items)}`, 'blocked'];
          return;
        }

        if (ruling.unscanned && !allowSendOnScanFailure()) {
          shown = ['Paste not added — it could not be scanned', 'blocked'];
          return;
        }

        const cleaned = applySubs(text, asSubs(ruling.redactValues, ruling.substitutions));
        insertPastedText(el, cleaned);

        if (items.length) {
          recordAction({
            tool: ADAPTER.id, event: 'paste', action, items, detail: '', sent: false,
            llm: verdict && verdict.llm
          });
          shown = [`${describeItems(items)} — from the pasted text`, 'blocked'];
        } else if (ruling.unscanned) {
          shown = ['Pasted without a completed scan', 'blocked'];
        }
      } catch (err) {
        // Never leave the user's paste in limbo: fall back to the failure
        // policy, the same one a failed submit scan follows.
        log(`  ↳ paste hold failed: ${err && err.message}`);
        if (allowSendOnScanFailure()) {
          insertPastedText(el, text);
          shown = ['Pasted without a completed scan', 'blocked'];
        } else {
          shown = ['Paste not added — it could not be scanned', 'blocked'];
        }
      } finally {
        if (shown) statusDone(shown[0], shown[1]);
        else statusDone(null);
        updateBadge();
      }
    })();

    pasteHolds.add(work);
    work.then(() => pasteHolds.delete(work), () => pasteHolds.delete(work));
    return work;
  }

  // Give the (cleaned) text to the page as a paste, so the site does whatever
  // it normally does with one — inline text, or its own "pasted text"
  // attachment. If no editor takes the synthetic paste, type it in instead.
  function insertPastedText(el, text) {
    if (!text) return false;
    const node = (el && el.isConnected !== false ? el : null) || findComposer();
    if (!node) return false;

    const before = readText(node);
    let handled = false;
    bypassFileEvents = true;            // onPaste must not hold our own paste
    try {
      if (typeof node.focus === 'function') node.focus();
      const dt = new DataTransfer();
      dt.setData('text/plain', text);
      const ev = new ClipboardEvent('paste', {
        bubbles: true, cancelable: true, composed: true, clipboardData: dt
      });
      node.dispatchEvent(ev);
      handled = !!ev.defaultPrevented;  // an editor that took it cancels the default
    } catch (err) {
      log(`  ↳ could not replay paste: ${err && err.message}`);
    } finally {
      bypassFileEvents = false;
    }

    if (!handled && readText(node) === before) {
      try { document.execCommand('insertText', false, text); } catch (_) { /* nothing else to try */ }
    }
    syncBuffer(node);
    return true;
  }

  // =======================================================================
  // Submit gate
  // =======================================================================
  function onKeyDown(e) {
    if (replaying) return;                            // our own replayed Enter
    if (fromReview(e)) return;
    const el = resolveComposer(eventTarget(e));
    if (!el) return;

    const isEnter = e.key === 'Enter' || e.code === 'NumpadEnter';
    if (!isEnter) return;
    if (e.shiftKey) return;
    if (e.isComposing || e.keyCode === 229) return;

    gateSubmit(e, el, 'Enter key');
  }

  function isStopButton(btn) {
    const aria = btn.getAttribute('aria-label') || '';
    const title = btn.getAttribute('title') || '';
    return ADAPTER.stopPattern.test(aria) || ADAPTER.stopPattern.test(title);
  }

  const BUTTONISH_SEL = 'button, [role="button"], input[type="submit"]';

  function findSendButtonInPath(e) {
    const path = typeof e.composedPath === 'function' ? e.composedPath() : [e.target];
    for (const n of path) {
      if (!n || n.nodeType !== 1 || !n.matches) continue;
      for (const sel of ADAPTER.sendButton) if (n.matches(sel)) return n;
    }
    return discoveredSendInPath(path);
  }

  // No adapter selector matched what was pressed. Fall back to the remembered
  // send button, or one discovery is confident about — never a guess: the
  // gate cancels this press, so a wrong answer eats a click meant for
  // something else. Runs for every press on the page, so it bails out early
  // unless a button was actually pressed.
  function discoveredSendInPath(path) {
    if (!DISCOVERY) return null;
    const buttons = path.filter((n) => n && n.nodeType === 1 && typeof n.matches === 'function' && safeMatches(n, BUTTONISH_SEL));
    if (!buttons.length) return null;

    const composer = currentComposer || findComposer();
    if (!composer) return null;
    for (const btn of buttons) {
      if (remembered.sendButton && safeMatches(btn, remembered.sendButton)) return btn;
      if (DISCOVERY.isSendButton(btn, composer)) {
        remember('sendButton', btn);
        return btn;
      }
    }
    return null;
  }

  // One physical press of the send button is ONE submit: pointerdown, then
  // mousedown, then click. All three must be cancelled (a site may send on any
  // of them), but only the first may open a gate. gateInFlight alone cannot
  // tell the later events apart from a new press: the local engine answers in
  // milliseconds, so the gate has usually finished before the press's click
  // arrives. That click then opened a second gate on the freshly cleaned text
  // and sent it, skipping the review press that Enter requires.
  let pressGatedAt = 0;
  // A press that never produced a click (pointer dragged off the button) must
  // not swallow a later, unrelated one.
  const PRESS_WINDOW_MS = 1500;
  function safeMatches(el, sel) {
    try { return el.matches(sel); } catch (_) { return false; }
  }

  function onSendPointer(e) {
    if (replaying) return;
    if (fromReview(e)) return;
    const btn = findSendButtonInPath(e);
    if (!btn || isStopButton(btn)) return;

    if (e.type === 'pointerdown') {
      pressGatedAt = 0;                               // a new press begins
    } else if (pressGatedAt && Date.now() - pressGatedAt < PRESS_WINDOW_MS) {
      // The rest of a press whose gate already ran: cancel, do not re-gate.
      e.preventDefault();
      e.stopPropagation();
      if (e.stopImmediatePropagation) e.stopImmediatePropagation();
      if (e.type === 'click') pressGatedAt = 0;       // the press is over
      return;
    }

    // A keyboard-activated button (Tab, then Space/Enter) fires only `click`,
    // with no pointerdown before it, so it reaches here and is gated normally.
    if (gateSubmit(e, findComposer(), 'Send button')) pressGatedAt = Date.now();
  }

  function findSendButton() {
    const btns = deepQueryAllOf(ADAPTER.sendButton);
    for (const btn of btns) {
      if (btn.disabled) continue;
      if (isStopButton(btn)) continue;
      return btn;
    }
    return discoverSendButton();
  }

  // The replay's fallback when no adapter selector finds Send. With nothing
  // confident it returns null, and replaySubmit falls back to a synthetic Enter.
  function discoverSendButton() {
    if (!DISCOVERY) return null;
    const composer = currentComposer || findComposer();
    if (!composer) return null;
    if (remembered.sendButton) {
      const b = safeQueryFirst(remembered.sendButton);
      if (b && !b.disabled && !isStopButton(b) && DISCOVERY.isSendButton(b, composer)) return b;
    }
    const b = DISCOVERY.findSendButton(composer);
    if (!b || isStopButton(b)) return null;
    remember('sendButton', b);
    return b;
  }

  // Swallow the submit so the page never sees it. Returns true when the event
  // was taken (a gate opened, or one already in flight absorbed it), false
  // when there was nothing to check and the page was left to handle it.
  function gateSubmit(e, el, via) {
    const text = currentText(el);

    if (!text || !text.trim()) {
      // An empty box is not "nothing to check" while a held paste is still
      // being scanned — that text is on its way in.
      if (!pendingScans.size && !pasteHolds.size) return false;   // nothing to check
    }

    e.preventDefault();
    e.stopPropagation();
    if (e.stopImmediatePropagation) e.stopImmediatePropagation();

    // pointerdown + mousedown + click all fire for one press; while the gate
    // is still running the later ones are swallowed here (onSendPointer
    // covers the ones that arrive after it has finished).
    if (gateInFlight) return true;

    gateInFlight = true;
    heldSubmits++;
    updateBadge();

    runGate(el, via, text).finally(() => {
      gateInFlight = false;
      updateBadge();
    });
    return true;
  }

  async function runGate(el, via, text) {
    log(`SUBMIT via ${via} HELD — ${text.length} chars`, truncate(text));
    // Prompt text is scanned on this machine (the local host and its model),
    // so say so; attachments may be going to the DLP server instead.
    statusBusy(pendingScans.size ? 'Checking prompt on device and attachments…' : 'Checking on device…');
    // The model usually answers within a second; past that, show it is still
    // working rather than looking stuck. statusStillBusy leaves the ref-count.
    const slowTimer = setTimeout(() => statusStillBusy('Still checking on device…'), GATE_SLOW_NOTICE_MS);
    hideReview();

    clearTimeout(inputDebounceTimer);
    inputDebounceTimer = null;
    submits++;

    // A held paste lands (cleaned) only once its verdict is in, so the text
    // read at Enter may be missing it. Wait for it, then read the box again.
    // Each hold settles itself within PASTE_GATE_TIMEOUT_MS; the extra second
    // only guards against a hold that somehow never settles.
    if (pasteHolds.size) {
      log(`  ↳ waiting for ${pasteHolds.size} held paste(s)`);
      await withTimeout(Promise.allSettled([...pasteHolds]), PASTE_GATE_TIMEOUT_MS + 1000);
      text = currentText(el || findComposer());
    }

    // An approval given for a prompt that has since been swapped for another
    // one must not exempt this one, however quickly Enter followed.
    checkReview();

    // The verdict for EXACTLY the text being sent: the rolling scan's if it
    // finished (instant send after a pause in typing), the rolling scan itself
    // if it is still running (no second request queued behind it), else a new
    // scan. Scans of text the user has since edited are neither awaited nor
    // evaluated, so a value they already deleted cannot hold this prompt back.
    const hasText = !!(text && text.trim());
    if (hasText && cachedVerdict(text)) log('  ↳ using verdict from the rolling scan');
    else if (hasText && inflightText && inflightText.text === text) log('  ↳ waiting for the rolling scan');
    const textScan = hasText ? scanTextFor(text, 'submit') : Promise.resolve(null);

    // ...and every in-flight file scan, including a file dropped moments ago.
    const drained = await withTimeout(
      Promise.all([textScan, drainPendingScans()])
        .then(([textVerdict, fileVerdicts]) => (textVerdict ? [textVerdict] : []).concat(fileVerdicts)),
      SUBMIT_GATE_TIMEOUT_MS
    );
    clearTimeout(slowTimer);

    if (drained.timedOut) {
      log(`  ↳ scans unfinished after ${SUBMIT_GATE_TIMEOUT_MS}ms`);
      return finishGate(el, via, allowSendOnScanFailure(), 'scan-timeout');
    }

    const verdicts = drained.value || [];

    // THE decision is the policy engine's, not ours. content.js detects and
    // enforces; what "sensitive" should cost is configured in the console.
    // Originals the user already chose to keep are exempt, where policy allows.
    const ruling = POLICY.evaluate(verdicts, { approved });

    const subs = asSubs(ruling.redactValues, ruling.substitutions);
    const composer = el || findComposer();
    // The worker's REDACT_TEXT for this same scan usually lands first, so the
    // box may already be cleaned. The original to offer back is then the text
    // this gate scanned, not what is in the box now.
    const inBox = readText(composer);
    const beforeEdit = sameText(applySubs(text || '', subs), inBox) ? text : inBox;
    if (subs.length) await redactComposerWithRetry(subs);

    // ruling.replaced must be here too, or a 'replace' policy acts on the
    // prompt and leaves no trace in the console or the history.
    const items = [...ruling.blocked, ...ruling.redacted, ...ruling.replaced,
                   ...ruling.overridden, ...ruling.warned, ...ruling.fileBlocked];
    const action = ruling.blocked.length || ruling.fileBlocked.length ? 'block'
      : ruling.redacted.length ? 'redact'
        : ruling.replaced.length ? 'replace'
          : ruling.overridden.length ? 'override'
            : ruling.warned.length ? 'warn' : 'allow';

    const textVerdict = verdicts.find((v) => v && v.kind === 'text');
    recordAction({
      tool: ADAPTER.id, event: 'submit', action, items,
      detail: ruling.unscanned ? 'some scans did not complete' : '',
      sent: ruling.send,
      llm: textVerdict ? textVerdict.llm : undefined
    });

    if (!ruling.send) {
      const what = describeItems(items);
      log(`  ↳ HELD BACK by policy — ${what}`);
      holdForReview(beforeEdit, readText(findComposer()), subs, ruling.reviewable);
      const out = finishGate(el, via, false,
        ruling.unscanned && !ruling.blocked.length ? 'scan-failed' : 'sensitive-content', what);
      showReview();
      return out;
    }

    // The prompt was rewritten, or flagged, and is going out: say so, or the
    // user sends an edited prompt — or one with a warning — without being
    // told. finishGate shows it as the gate's FINAL message: raising it here
    // and letting finishGate close the gate hid it again in the same tick.
    const edited = [...ruling.redacted, ...ruling.replaced];
    let sentNote = null;
    if (edited.length || ruling.warned.length || ruling.overridden.length) {
      const what = describeItems([...edited, ...ruling.overridden, ...ruling.warned]);
      log(`  ↳ sending — ${what}`);
      sentNote = `Sent — ${what}`;
    }

    log('  ↳ policy allows sending');
    return finishGate(el, via, true, ruling.unscanned ? 'scan-failed' : 'clean', null, sentNote);
  }

  // "2× EMAIL replaced, 1× PAN removed" — the status has to say what was DONE,
  // not just that something was found. Redact and replace leave the prompt in
  // very different states and the user is about to press Enter on it.
  const VERB = {
    block: 'blocked', redact: 'removed', replace: 'replaced with a placeholder',
    warn: 'flagged', allow: 'allowed', override: 'kept by you'
  };

  function describeItems(list) {
    const byAction = new Map();
    for (const i of list) {
      const a = i.overridden ? 'override' : (i.action || 'block');
      if (!byAction.has(a)) byAction.set(a, []);
      byAction.get(a).push(`${i.count}× ${i.category}`);
    }
    return [...byAction.entries()]
      .map(([a, parts]) => `${parts.join(', ')} ${VERB[a] || a}`)
      .join('; ');
  }

  // One place that both writes history and drives the console pill.
  function recordAction(entry) {
    try {
      if (globalThis.AIDLP_PANEL) globalThis.AIDLP_PANEL.record(entry);
      else POLICY.addHistory(entry);
    } catch (_) { /* console not mounted */ }
  }

  // Turn the per-match detail from an out-of-band edit into the same shape the
  // submit gate records, so both paths land in history looking alike.
  function reportOutOfBandEdit(msg) {
    const byCategory = new Map();

    for (const m of msg.matches || []) {
      const key = m.pattern || 'Sensitive data';
      if (!byCategory.has(key)) {
        byCategory.set(key, {
          category: key, count: 0,
          // The server's action is authoritative — it is what actually decided
          // the edit. actionFor() is only a fallback for an older server.
          action: m.action || POLICY.actionFor(key),
          policyId: m.policyId || null,
          policyName: m.policyName || null,
          source: m.source || 'regex'
        });
      }
      byCategory.get(key).count++;
    }

    // No per-match detail (older server): fall back to the flat pattern list so
    // the entry still says something rather than nothing.
    if (!byCategory.size) {
      for (const c of msg.matchedPatterns || ['Sensitive data']) {
        byCategory.set(c, { category: c, count: 1, action: POLICY.actionFor(c) });
      }
    }

    const items = [...byCategory.values()];
    if (!items.length) return;

    // One action for the entry, picked the same way the submit gate picks it.
    const has = (a) => items.some((i) => i.action === a);
    const action = has('block') ? 'block'
      : has('redact') ? 'redact'
        : has('replace') ? 'replace'
          : has('warn') ? 'warn' : 'allow';

    recordAction({
      tool: ADAPTER.id,
      // 'input-idle' / 'paste' rather than 'submit', so history distinguishes
      // an edit made as the user typed from one made when they pressed Enter.
      event: msg.event || 'input-idle',
      action, items,
      detail: '',
      // The prompt was edited in place and is still sitting in the composer;
      // nothing has been sent anywhere.
      sent: false,
      llm: msg.llm
    });

    const what = describeItems(items);
    log(`  ↳ composer edited out of band — ${what}`);
    statusAlert(`${what} — your prompt was edited`);
  }

  // =======================================================================
  // User override — keep an original the policy masked, where it allows.
  // =======================================================================
  // The admin decides per policy whether a user may do this at all (`override`:
  // never | justify | allow, see policy.js). The user decides per value. An
  // approval only exempts the value from enforcement for the next send; the
  // value itself stays in memory and is never written anywhere.

  const OVERRIDE_RANK = { never: 0, justify: 1, allow: 2 };
  const ENFORCING = ['block', 'redact', 'replace'];
  const REVIEW_MAX_ROWS = 8;

  // Findings for an edit the typing scan made, in the same shape evaluate()'s
  // `reviewable` has. Only values that were actually edited are listed.
  function findingsFromMatches(msg, subs) {
    const edited = new Map(subs.map((x) => [x.value, x.with]));
    const out = [];
    for (const m of msg.matches || []) {
      if (!m || !m.value || !edited.has(m.value)) continue;
      const category = m.pattern || 'Sensitive data';
      const action = m.action || POLICY.actionFor(category);
      if (!ENFORCING.includes(action)) continue;
      out.push({
        value: m.value, with: edited.get(m.value) || '', category, action,
        override: POLICY.overrideFor(category),
        policyId: m.policyId || null, policyName: m.policyName || null
      });
    }
    return out;
  }

  // One row per value. A value two detectors matched gets the STRICTER of the
  // two override settings, so the card never offers what the gate would refuse.
  function holdForReview(original, edited, subs, reviewable) {
    const byValue = new Map();
    for (const f of reviewable || []) {
      const prev = byValue.get(f.value);
      if (!prev || OVERRIDE_RANK[f.override] < OVERRIDE_RANK[prev.override]) {
        byValue.set(f.value, Object.assign({}, f, { with: f.with || (prev && prev.with) || '' }));
      }
    }
    const findings = [...byValue.values()];
    // Nothing in the box before the edit: the user cleared it during the scan.
    held = findings.length && !isBlank(original) ? { original, edited, subs: subs || [], findings } : null;
    trackReview(edited);
  }

  function clearOverrides() {
    approved.clear();
    held = null;
    hideReview();
    stopReviewCheck();
  }

  // ---- a review lasts as long as its prompt ---------------------------------
  // The card and the approvals are about ONE prompt, which can go away without
  // being sent: deleted, replaced by another, or left behind on another page.
  // Input events alone do not show that (claude.ai's editor handles Delete
  // itself, and these sites change page without a reload), so the box is also
  // checked on a timer while a review is open. When in doubt the review ends:
  // the worst case is that the user is asked again.

  const squash = (t) => String(t || '').replace(/[\s\u200b-\u200d\u2060\ufeff]+/g, '');
  const isBlank = (t) => !squash(t);

  function trackReview(text) {
    reviewText = text || '';
    reviewPath = location.pathname;
    if (!reviewTimer && (held || approved.size)) reviewTimer = setInterval(checkReview, REVIEW_CHECK_MS);
  }

  function stopReviewCheck() {
    clearInterval(reviewTimer);
    reviewTimer = null;
    reviewText = '';
  }

  // True when one change took away most of the prompt: select all, then type or
  // paste. Kept values are left out of the comparison, or a different prompt
  // naming the same person would look like the old one.
  function promptReplaced(before, after) {
    const strip = (t) => squash([...approved.keys()].reduce((s, v) => s.split(v).join(''), t));
    const a = strip(before);
    const b = strip(after);
    const max = Math.min(a.length, b.length);
    let head = 0;
    while (head < max && a[head] === b[head]) head++;
    let tail = 0;
    while (tail < max - head && a[a.length - 1 - tail] === b[b.length - 1 - tail]) tail++;
    return (head + tail) * 2 < a.length;
  }

  function checkReview() {
    if (!held && !approved.size) return stopReviewCheck();
    if (Date.now() < suppressInputUntil) return;      // our own edit is settling

    const el = findComposer();
    if (!el || location.pathname !== reviewPath) return clearOverrides();
    const now = readText(el);
    if (now === reviewText) return;

    if (isBlank(reviewText)) {
      // We removed everything there was, and the user has started again. An
      // approval still counts: they may be retyping the value they kept.
      if (isBlank(now)) return;
      held = null;
      hideReview();
    } else if (isBlank(now) || promptReplaced(reviewText, now)) {
      log('  ↳ the reviewed prompt is gone — review closed');
      return clearOverrides();
    }
    reviewText = now;
  }

  /**
   * Keep the original of one held value. Returns { ok, restored, error }.
   * `restored` says whether it was put back in the composer; when the user has
   * edited the prompt since, it is not, but the approval still stands, so
   * retyping it is not masked again.
   */
  function approveOriginal(value, reason) {
    const f = held && held.findings.find((x) => x.value === value);
    if (!f) return { ok: false, error: 'nothing is held for that value' };
    if (f.override === 'never') return { ok: false, error: 'this policy does not allow keeping the original' };
    const why = String(reason || '').trim().slice(0, 200);
    if (f.override === 'justify' && why.length < 4) {
      return { ok: false, error: 'a reason is required to keep this value' };
    }

    approved.set(value, { category: f.category, reason: why || null, at: Date.now() });
    f.kept = true;
    f.reason = why || null;
    const restored = restoreOriginal(f);
    trackReview(readText(findComposer()));
    log(`  ↳ user kept 1× ${f.category} (${f.override}${why ? ', with a reason' : ''}) — restored=${restored}`);

    // Another value may still be blocked outright; "press Enter" would be a lie.
    const stillBlocked = held.findings.some((x) => !x.kept && x.action === 'block');
    const next = stillBlocked ? 'another value still blocks this prompt' : 'press Enter to send';
    const msg = restored
      ? `Kept your original ${f.category} — ${next}`
      : `${f.category} will be allowed — retype it; ${next}`;
    renderStatus(msg, 'ok');
    mirrorToPanel(msg, 'ok');
    clearTimeout(statusHideTimer);
    statusHideTimer = setTimeout(hideStatus, 6000);
    renderReview();
    return { ok: true, restored };
  }

  function restoreOriginal(f) {
    const el = findComposer();
    if (!el) return false;
    const now = readText(el);
    let ok = false;

    if (now === held.edited) {
      // Untouched since the gate edited it: rebuild from the original with
      // every substitution except the approved ones. This is the only way to
      // put back a REMOVED value — its position is gone from the edited text.
      const target = applySubs(held.original, held.subs.filter((x) => !approved.has(x.value)));
      suppressInputUntil = Date.now() + SUPPRESS_INPUT_MS;
      // Line by line first: rewriting the whole box loses the paragraphs.
      if (!restoreLines(el, f) || !sameLetters(readText(el), target)) replaceAllText(el, target);
      suppressInputUntil = Date.now() + SUPPRESS_INPUT_MS;
      ok = readText(el).includes(f.value);
    } else if (f.with && now.includes(f.with)) {
      // Edited since, but the placeholder is still there: swap it back.
      ok = !!redactComposer([{ value: f.with, with: f.value }]);
    } else {
      ok = now.includes(f.value);        // a block leaves the text as it was
    }

    if (ok) {
      held.edited = readText(el);
      buffers.set(el, held.edited);
    }
    return ok;
  }

  // Put a removed value back by rewriting only the lines it was on. False when
  // a line cannot be found as one text node (a plain field, a line holding only
  // the value, or one the editor splits up); the caller rewrites the box then.
  function restoreLines(el, f) {
    if (el.tagName === 'TEXTAREA' || el.tagName === 'INPUT') return false;
    const before = held.subs.filter((x) => x.value === f.value || !approved.has(x.value));
    const after = held.subs.filter((x) => !approved.has(x.value));
    const norm = (t) => t.replace(/\u00a0/g, ' ').trimEnd();

    const nodes = [];
    const walker = document.createTreeWalker(el, NodeFilter.SHOW_TEXT);
    let node;
    while ((node = walker.nextNode())) nodes.push(node);

    // Two lines can look the same once edited, so match them in order.
    const seen = new Map();
    const edits = [];
    for (const line of held.original.split('\n')) {
      const edited = norm(applySubs(line, before));
      const nth = seen.get(edited) || 0;
      seen.set(edited, nth + 1);
      if (!line.includes(f.value)) continue;
      const hit = edited && nodes.filter((n) => norm(n.nodeValue || '') === edited)[nth];
      if (!hit) return false;
      edits.push([hit, applySubs(line, after)]);
    }

    for (const [hit, text] of edits) {
      el.focus();
      const range = document.createRange();
      range.setStart(hit, 0);
      range.setEnd(hit, hit.nodeValue.length);
      selectRange(range);
      document.execCommand('insertText', false, text);
    }
    return edits.length > 0;
  }

  // ---- the review card ----------------------------------------------------
  // Built with createElement only: M365 enforces Trusted Types, which rejects
  // innerHTML. Lives in a shadow root where there is one, so the page's CSS
  // cannot restyle it, and every handler above skips events from inside it.
  const REVIEW_ID = '__aidlp_review__';
  let reviewHost = null;
  let reviewRoot = null;
  let reviewOpen = null;                // value whose reason field is showing
  let reviewError = null;               // { value, text }

  function ensureReview() {
    if (!SHOW_STATUS_UI || !document.body) return null;
    if (reviewHost && reviewHost.isConnected !== false && reviewRoot) return reviewRoot;
    reviewHost = document.createElement('div');
    reviewHost.id = REVIEW_ID;
    Object.assign(reviewHost.style, {
      // Above the status pill (bottom: 96px), which can wrap to three lines.
      position: 'fixed', bottom: '190px', left: '50%', transform: 'translate(-50%,0)',
      zIndex: '2147483647', display: 'none'
    });
    reviewRoot = typeof reviewHost.attachShadow === 'function'
      ? reviewHost.attachShadow({ mode: 'open' })
      : reviewHost;
    document.body.appendChild(reviewHost);
    return reviewRoot;
  }

  function hideReview() {
    reviewOpen = null;
    reviewError = null;
    if (reviewHost) reviewHost.style.display = 'none';
  }

  // Only worth showing when there is something the user may do.
  function showReview() {
    if (!held || !held.findings.some((f) => f.override !== 'never')) return hideReview();
    reviewOpen = null;
    reviewError = null;
    renderReview();
  }

  function mk(tag, style, text) {
    const n = document.createElement(tag);
    if (style && n.style) Object.assign(n.style, style);
    if (text !== undefined) n.textContent = text;
    return n;
  }

  function on(node, type, fn) {
    if (node && typeof node.addEventListener === 'function') node.addEventListener(type, fn);
  }

  const clip = (v, n = 32) => (v.length > n ? `${v.slice(0, n - 1)}…` : v);

  function renderReview() {
    const root = ensureReview();
    if (!root || !held) return;
    try {
      root.textContent = '';
      const card = mk('div', {
        width: 'min(440px, 86vw)', maxHeight: '50vh', overflow: 'auto',
        background: '#fff', color: '#202124', borderRadius: '12px',
        boxShadow: '0 8px 30px rgba(0,0,0,.35)', border: '1px solid rgba(0,0,0,.12)',
        font: '13px/1.45 -apple-system,Segoe UI,system-ui,sans-serif', padding: '12px 14px'
      });

      const head = mk('div', { display: 'flex', alignItems: 'center', gap: '8px', marginBottom: '4px' });
      head.appendChild(mk('b', { flex: '1 1 auto' }, 'Review before sending'));
      const close = mk('button', {
        border: '0', background: 'transparent', cursor: 'pointer', fontSize: '16px', color: '#5f6368'
      }, '×');
      close.type = 'button';
      if (close.setAttribute) close.setAttribute('aria-label', 'Close review');
      on(close, 'click', (e) => { e.stopPropagation(); hideReview(); });
      head.appendChild(close);
      card.appendChild(head);

      card.appendChild(mk('div', { color: '#5f6368', fontSize: '12px', marginBottom: '8px' },
        'Press Enter to send the prompt as it is now, or keep an original where your policy allows. ' +
        'Kept values are recorded in history (type and reason only).'));

      for (const f of held.findings.slice(0, REVIEW_MAX_ROWS)) card.appendChild(reviewRow(f));
      if (held.findings.length > REVIEW_MAX_ROWS) {
        card.appendChild(mk('div', { color: '#5f6368', fontSize: '12px' },
          `+${held.findings.length - REVIEW_MAX_ROWS} more not shown`));
      }

      root.appendChild(card);
      reviewHost.style.display = 'block';
    } catch (err) {
      warn('could not draw the review card', String(err));
    }
  }

  function reviewRow(f) {
    const row = mk('div', { padding: '8px 0', borderTop: '1px solid rgba(0,0,0,.08)' });
    const line = mk('div', { display: 'flex', alignItems: 'center', gap: '8px' });
    const what = mk('div', { flex: '1 1 auto', minWidth: '0' });
    what.appendChild(mk('div', { fontWeight: '600' }, `${f.category} · ${VERB[f.action] || f.action}`));
    what.appendChild(mk('div', { color: '#5f6368', fontSize: '12px', wordBreak: 'break-all' },
      `“${clip(f.value)}”${f.with ? ` → ${f.with}` : ''}`));
    line.appendChild(what);

    if (f.kept) {
      line.appendChild(mk('span', { color: '#12805c', fontWeight: '600', whiteSpace: 'nowrap' }, 'Kept ✓'));
    } else if (f.override === 'never') {
      line.appendChild(mk('span', { color: '#9aa0a6', fontSize: '12px', whiteSpace: 'nowrap' }, 'Required by policy'));
    } else {
      const btn = mk('button', {
        border: '1px solid #2563EB', color: '#2563EB', background: '#fff', borderRadius: '6px',
        padding: '4px 10px', cursor: 'pointer', whiteSpace: 'nowrap', font: 'inherit'
      }, f.override === 'justify' ? 'Keep original…' : 'Keep original');
      btn.type = 'button';
      on(btn, 'click', (e) => {
        e.stopPropagation();
        if (f.override === 'allow') return keepFromCard(f.value, '');
        reviewOpen = reviewOpen === f.value ? null : f.value;
        reviewError = null;
        renderReview();
      });
      line.appendChild(btn);
    }
    row.appendChild(line);

    if (!f.kept && f.override === 'justify' && reviewOpen === f.value) {
      const form = mk('div', { display: 'flex', gap: '6px', marginTop: '6px' });
      const input = mk('input', {
        flex: '1 1 auto', padding: '5px 8px', border: '1px solid rgba(0,0,0,.2)', borderRadius: '6px', font: 'inherit'
      });
      input.type = 'text';
      input.placeholder = 'Why does this need to be sent?';
      input.maxLength = 200;
      const ok = mk('button', {
        border: '0', background: '#2563EB', color: '#fff', borderRadius: '6px',
        padding: '5px 10px', cursor: 'pointer', font: 'inherit'
      }, 'Confirm');
      ok.type = 'button';
      const submit = (e) => { if (e) e.stopPropagation(); keepFromCard(f.value, input.value); };
      on(ok, 'click', submit);
      on(input, 'keydown', (e) => {
        e.stopPropagation();
        if (e.key === 'Enter') { e.preventDefault(); submit(); }
      });
      form.appendChild(input);
      form.appendChild(ok);
      row.appendChild(form);
      setTimeout(() => { try { input.focus(); } catch (_) {} }, 0);
    }

    if (reviewError && reviewError.value === f.value) {
      row.appendChild(mk('div', { color: '#D93025', fontSize: '12px', marginTop: '4px' }, reviewError.text));
    }
    return row;
  }

  function keepFromCard(value, reason) {
    const res = approveOriginal(value, reason);
    if (!res.ok) {
      reviewError = { value, text: res.error };
      renderReview();
    } else {
      reviewOpen = null;
    }
  }

  // The isolated world's view of the review, for tests and for the console.
  // Never reachable from the page: content scripts do not share globals with it.
  globalThis.AIDLP_REVIEW = {
    pending: () => (held ? held.findings.map((f) => ({
      value: f.value, with: f.with, category: f.category, action: f.action,
      override: f.override, kept: !!f.kept
    })) : []),
    keep: approveOriginal,
    approvedCount: () => approved.size,
    dismiss: hideReview
  };

  // `sentNote` is what to tell the user once an allowed prompt has gone
  // ("Sent — 1× IPv4 flagged"); null means a clean send, which needs no pill.
  function finishGate(el, via, allowSend, reason, detail, sentNote) {
    if (!allowSend) {
      blockedSubmits++;
      updateBadge();
      statusDone(
        reason === 'sensitive-content'
          ? `Not sent — ${detail || 'sensitive data handled'}. Press Enter to send the cleaned prompt.`
          : `Not sent — could not scan (${reason})`,
        'blocked'
      );
      return false;
    }

    if (reason !== 'clean') log(`  ↳ releasing anyway (${reason})`);

    const sent = replaySubmit(el, via);
    // Approvals are for THIS prompt. Once it has gone, the next prompt starts
    // from the policy again.
    if (sent) clearOverrides();
    if (!sent) statusDone('Could not send — please press Enter again', 'blocked');
    else if (reason !== 'clean') {
      statusDone(`Sent without a completed scan (${reason})${sentNote ? ` — ${sentNote.replace(/^Sent — /, '')}` : ''}`, 'blocked');
    } else statusDone(sentNote, 'warn');   // null: a clean send just clears the spinner
    return sent;
  }

  // Re-issue the submit we swallowed. Clicking the page's own button is far
  // more reliable than synthesising Enter, which editors can ignore.
  function replaySubmit(el, via) {
    const btn = findSendButton();

    replaying = true;   // our interceptors pass through while this is set
    try {
      if (btn) {
        btn.click();
        log(`  ↳ replayed via send button (original: ${via})`);
        return true;
      }

      const target = el || findComposer();
      if (!target) return false;

      target.focus();
      const opts = { key: 'Enter', code: 'Enter', keyCode: 13, which: 13, bubbles: true, cancelable: true, composed: true };
      target.dispatchEvent(new KeyboardEvent('keydown', opts));
      target.dispatchEvent(new KeyboardEvent('keypress', opts));
      target.dispatchEvent(new KeyboardEvent('keyup', opts));
      log(`  ↳ replayed via synthetic Enter (original: ${via})`);
      return true;
    } finally {
      // Cleared synchronously — dispatch is synchronous, so a later real
      // keypress is never mistaken for our replay.
      replaying = false;
    }
  }

  // =======================================================================
  // Upload gate — the file never reaches the site unless it is clean.
  // =======================================================================
  function onFileChange(e) {
    const t = eventTarget(e);
    if (!t || t.tagName !== 'INPUT' || t.type !== 'file') return;
    if (bypassFileEvents) return;
    if (!t.files || !t.files.length) return;

    const files = Array.from(t.files);

    // `change` is not cancelable, so preventDefault is useless: stop the page's
    // listener from running and empty the input instead.
    e.stopPropagation();
    if (e.stopImmediatePropagation) e.stopImmediatePropagation();
    try { t.value = ''; } catch (_) { /* replay still works */ }

    gateFiles(files, 'file picker', (out) => replayFileInput(t, out || files));
  }

  function onDrop(e) {
    const dt = e.dataTransfer;
    if (!dt || !dt.files || !dt.files.length) return;
    if (bypassFileEvents) return;

    const files = Array.from(dt.files);
    const target = e.target;
    const { clientX, clientY } = e;

    e.preventDefault();
    e.stopPropagation();
    if (e.stopImmediatePropagation) e.stopImmediatePropagation();

    // The site hides its "drop a file here" overlay from its own drop handler,
    // which we just cancelled — so unwind its drag state with an EMPTY drop or
    // the overlay hangs around forever.
    dismissDragOverlay(target, clientX, clientY);

    gateFiles(files, 'drag & drop', (out) => replayDrop(target, out || files, clientX, clientY));
  }

  function dismissDragOverlay(target, clientX, clientY) {
    const node = target || currentComposer || document.body;
    bypassFileEvents = true;
    try {
      for (const type of ['dragleave', 'drop', 'dragend']) {
        node.dispatchEvent(new DragEvent(type, {
          bubbles: true, cancelable: true, composed: true,
          dataTransfer: new DataTransfer(), clientX, clientY
        }));
      }
    } catch (err) {
      log(`  ↳ could not dismiss drag overlay: ${err && err.message}`);
    } finally {
      bypassFileEvents = false;
    }
  }

  function gatherClipboardFiles(cd) {
    const out = [];
    if (cd && cd.items) {
      for (const it of cd.items) {
        if (it.kind === 'file') { const f = it.getAsFile(); if (f) out.push(f); }
      }
    }
    if (cd && cd.files) for (const f of cd.files) out.push(f);
    return out;
  }

  const fileKey = (f) => `${f.name}|${f.size}|${f.lastModified}`;

  // One scan per file per window — overlapping change/drop/paste events for a
  // single user action reuse the in-flight promise instead of rescanning.
  function scanForFile(file, via, alive) {
    const now = Date.now();
    for (const [k, entry] of recentFiles) {
      if (now - entry.ts > FILE_DEDUP_MS) recentFiles.delete(k);
    }
    const key = file;
    const existing = recentFiles.get(key);
    // A hit here is the same user action arriving twice within FILE_DEDUP_MS,
    // so the scan already running is beating on the batch that started it.
    if (existing) return existing.promise;

    const promise = processFile(file, via, alive);
    recentFiles.set(key, { ts: now, promise });
    return promise;
  }

  async function gateFiles(files, via, replay) {
    updateBadge();

    if (!POLICY.get().enabled) {                 // protection switched off
      replay();
      return true;
    }

    // Extension blocklist is decided before a single byte is read — no point
    // uploading a 40 MB .exe to the scanner to be told what the name said.
    const banned = files.filter((f) => POLICY.evaluateFileName(f.name) === 'block');
    if (banned.length) {
      const names = banned.map((f) => f.name).join(', ');
      const pol = POLICY.fileTypePolicy ? POLICY.fileTypePolicy() : null;
      log(`  ↳ UPLOAD BLOCKED by extension policy — ${names}`);
      recordAction({
        tool: ADAPTER.id, event: 'upload', action: 'block',
        // Carry the policy through so history names what blocked it. Without
        // this the entry logs policyId: null and the console cannot tell the
        // user which rule to turn off.
        items: [{
          category: 'Blocked file type', count: banned.length, action: 'block',
          policyId: pol ? pol.id : null, policyName: pol ? pol.name : null
        }],
        detail: names, sent: false
      });
      blockedUploads += banned.length;
      updateBadge();
      statusDone(
        `Upload blocked: ${names} — file type not allowed` +
        (pol ? ` (${pol.name})` : ''),
        'blocked'
      );
      return false;
    }

    log(`UPLOAD via ${via} HELD — scanning ${files.length} file(s)`);
    statusBusy(files.length === 1
      ? `Scanning “${files[0].name}” before upload…`
      : `Scanning ${files.length} files before upload…`);

    let protectedImages;
    try { protectedImages = await Promise.all(files.map(f => AIDLP_IMAGE.isImage(f))); }
    catch (_) { return releaseFiles(files, replay, false, 'scan-failed'); }
    const hasImages = protectedImages.some(Boolean);
    if (hasImages && new Set(files.map(f => f.name)).size !== files.length) {
      return releaseFiles(files, replay, false, 'ambiguous-file-names');
    }
    const budget = hasImages || fileScanEngine === 'native'
      ? UPLOAD_GATE_TIMEOUT_NATIVE_MS
      : UPLOAD_GATE_TIMEOUT_MS;

    // Shared across the batch on purpose: one worker serves all of these files,
    // so traffic for any of them proves the pipe is alive for all of them.
    const alive = { beat: () => {} };

    const pending = Promise.all(files.map((f) => scanForFile(f, via, alive)));
    const settled = hasImages
      ? await withTimeout(pending, 120000)
      : await withIdleTimeout(pending, budget, (beat) => { alive.beat = beat; });

    if (settled.timedOut) {
      log(`  ↳ file scan(s) went silent for ${budget}ms`);
      return releaseFiles(files, replay, !hasImages && allowUploadOnScanFailure(), 'scan-timeout');
    }

    const verdicts = settled.value || [];
    const policy = POLICY.get();

    // The gate owns file enforcement from here. Marking each verdict resolved
    // stops POLICY.evaluate() ruling on the same file again at submit time and
    // blocking a prompt whose attachment has already been dealt with.
    for (const v of verdicts) if (v) v.resolved = true;

    const failed = verdicts.filter((v) => !v || v.ok === false);
    const dangerous = verdicts.filter((v) => v && v.ok !== false && v.danger);

    // Scan failures are decided first: a file nobody could read is a different
    // problem from one that came back dirty, and acting on the dirty list while
    // part of the batch has no verdict at all would release the unknown ones.
    if (failed.length) {
      const allow = !hasImages && !failed.some(v => v?.forceBlock) && policy.files.onUnscannable === 'allow';
      const entry = {
        tool: ADAPTER.id, event: 'upload', action: allow ? 'warn' : 'block',
        items: [{ category: 'Unscannable file', count: failed.length, action: allow ? 'warn' : 'block' }],
        detail: failed.map((f) => (f && f.error) || 'scan failed').join('; ')
      };
      if (!allow) recordAction(Object.assign(entry, { sent: false }));
      return releaseFiles(files, replay, allow, 'scan-failed', allow ? { record: entry } : undefined);
    }

    const docCategoryPolicy = (cat) => {
      if (!cat || typeof POLICY.policyFor !== 'function') return null;
      return POLICY.policyFor(`DocCategory:${cat}`) || POLICY.policyFor(cat);
    };

    const categoryBlocked = verdicts.filter((v) => {
      if (!v || v.ok === false || !v.documentCategory) return false;
      const pol = docCategoryPolicy(v.documentCategory);
      return !!pol && pol.status === 'active' && pol.action === 'block';
    });
    if (categoryBlocked.length) {
      const names = categoryBlocked.map((v) => v.name || 'unknown').join(', ');
      const items = categoryBlocked.map((v) => {
        const pol = docCategoryPolicy(v.documentCategory);
        return {
          category: `DocCategory:${v.documentCategory}`,
          count: 1,
          action: 'block',
          policyId: pol ? pol.id : null,
          policyName: pol ? pol.name : null
        };
      });
      log(`  ↳ UPLOAD BLOCKED by document category policy — ${names}`);
      recordAction({
        tool: ADAPTER.id, event: 'upload', action: 'block', items,
        detail: categoryBlocked.map((v) => `${v.name} (${v.documentCategory})`).join(', '),
        sent: false
      });
      return releaseFiles(files, replay, false, 'sensitive', { names });
    }

    if (protectedImages.some((image, i) => image && (!verdicts[i]?.imageProtection || !verdicts[i]?.scanComplete || !verdicts[i]?.sanitized))) {
      return releaseFiles(files, replay, false, 'incomplete-image-scan');
    }
    const imageVerdicts = verdicts.filter(v => v?.imageProtection);
    if (imageVerdicts.some(v => !v.scanComplete || !v.sanitized)) return releaseFiles(files, replay, false, 'scan-failed');
    if (imageVerdicts.length) {
      if (policy.files.onSensitive === 'block' && imageVerdicts.some(v => v.danger)) return releaseFiles(files, replay, false, 'sensitive');
      const replacements = swapInSanitized(files, imageVerdicts);
      if (!replacements) return releaseFiles(files, replay, false, 'scan-failed');
      files = replacements;
    }
    if (dangerous.length) {
      // Two different findings share this branch:
      //   'Sensitive file' — the local engine found PII and handed back a
      //                      cleaned copy, so the upload can still go ahead
      //   'Infected file'  — the server's scanner; there is no clean version
      const sensitive = dangerous.filter((v) => v.category === 'Sensitive file' && !v.imageProtection);
      const infected = dangerous.filter((v) => v.category !== 'Sensitive file');

      if (infected.length && policy.files.onInfected !== 'allow') {
        const names = infected.map((v) => v.name || 'unknown').join(', ');
        log(`  ↳ UPLOAD BLOCKED — ${names}`);
        recordAction({
          tool: ADAPTER.id, event: 'upload', action: 'block',
          items: [{ category: 'Infected file', count: infected.length, action: 'block' }],
          detail: names, sent: false
        });
        return releaseFiles(files, replay, false, 'flagged', { names });
      }

      if (sensitive.length) return decideSensitive(files, sensitive, policy.files.onSensitive);
    }

    // Nothing sensitive was found, but an archive may still have held entries
    // the host could not read. Releasing those silently is the failure this
    // whole branch exists to avoid: "clean" would be claiming a verdict on
    // bytes nobody looked at.
    const skipped = skippedIn(verdicts);
    if (skipped.length) {
      const what = `${skipped.length} unscannable ${skipped.length === 1 ? 'entry' : 'entries'} left as-is`;
      log(`  ↳ ${files.length} file(s) clean, ${what} — handing over`);
      return releaseFiles(files, replay, true, 'clean-skipped', {
        what,
        record: {
          tool: ADAPTER.id, event: 'upload', action: 'warn',
          items: [{ category: 'Skipped file', count: skipped.length, action: 'warn' }],
          detail: describeSkipped(skipped)
        }
      });
    }

    log(`  ↳ ${files.length} file(s) clean — handing over`);
    return releaseFiles(files, replay, true, imageVerdicts.length ? 'sanitized' : 'clean', {
      what: `image inspection completed; metadata removed; ${imageVerdicts.reduce((n,v) => n + (v.warningCount || 0), 0)} policy warning(s)`,
      record: {
        tool: ADAPTER.id, event: 'upload', action: imageVerdicts.some(v => v.danger) ? 'replace' : 'allow',
        items: imageVerdicts.map(v => ({category:'Image protection', count:v.redactions || 0, action:v.danger ? 'replace' : 'allow'})), detail: files.map((f) => f.name).join(', ')
      }
    });

    // ---- what to do about the local engine's findings ---------------------
    // Declared inside the gate because every branch needs `replay` and the
    // batch it was built for; hoisting it would mean threading both through.
    function decideSensitive(batch, findings, setting) {
      const names = findings.map((v) => v.name || 'unknown').join(', ');
      const hits = findings.reduce((n, v) => n + (v.redactions || 0), 0);

      // Per-file policy overrides: block if flagged by a document-category
      // block policy or `v.blocked === true`; downgrade sanitize to warn if
      // every matched detector on the finding is governed by warn/allow.
      const catBlocked = findings.some((v) => {
        if (v.blocked === true) return true;
        const pol = docCategoryPolicy(v.documentCategory);
        return !!pol && pol.status === 'active' && pol.action === 'block';
      });
      let effectiveSetting = catBlocked ? 'block' : setting;
      const allWarnOrAllow = effectiveSetting === 'sanitize'
        && findings.every((v) => Array.isArray(v.matchedDetectors) && v.matchedDetectors.length > 0
          && v.matchedDetectors.every((d) => ['warn', 'allow'].includes(POLICY.actionFor(d))));
      if (allWarnOrAllow) effectiveSetting = 'warn';

      const categories = [...new Set(findings.map((v) => v.documentCategory).filter(Boolean))];
      const catSuffix = categories.length ? ` [Category: ${categories.join(', ')}]` : '';

      // The host's mode decides the VERB, and the verb decides the action. Only
      // 'remove' deletes anything; mask, label and hash all leave a substitute
      // behind, which is what the policy engine calls a replacement. Recording
      // a masked file as "redacted" tells the user their data was taken out
      // when a masked copy of it is what actually went up.
      const mode = (findings.find((v) => v.mode) || {}).mode || 'mask';
      const verb = SANITIZE_VERB[mode] || SANITIZE_VERB.mask;
      const sanitizeAction = mode === 'remove' ? 'redact' : 'replace';

      const items = [{
        category: 'Sensitive file', count: findings.length,
        action: effectiveSetting === 'block' ? 'block' : effectiveSetting === 'sanitize' ? sanitizeAction : 'warn'
      }];

      // A sanitized archive can still contain entries that were passed through
      // untouched. Those are the parts of the upload the cleaning did NOT
      // cover, so they belong in the same record rather than a separate one
      // the user has to go looking for.
      //
      // Read off the whole batch, not just `findings`: a batch can pair a
      // sensitive spreadsheet with a clean archive that still had an entry
      // nobody could read, and this branch is the only report that batch gets.
      const skipped = skippedIn(verdicts);
      if (skipped.length) {
        items.push({ category: 'Skipped file', count: skipped.length, action: 'warn' });
      }
      const skippedSuffix = skipped.length ? ` — left as-is: ${describeSkipped(skipped)}` : '';

      if (effectiveSetting === 'block') {
        log(`  ↳ UPLOAD BLOCKED — sensitive data in ${names}`);
        recordAction({
          tool: ADAPTER.id, event: 'upload', action: 'block', items,
          detail: `${hits} finding(s) in ${names}${catSuffix}${skippedSuffix}`, sent: false
        });
        return releaseFiles(batch, replay, false, 'sensitive', { names });
      }

      if (effectiveSetting === 'sanitize') {
        const cleaned = swapInSanitized(batch, findings);
        if (!cleaned) {
          // The host reported redactions but sent nothing usable back. Treat
          // that as a failed scan rather than releasing the original — the
          // whole reason this branch exists is that the original is not safe.
          warn('the local host reported redactions but returned no cleaned copy');
          recordAction({
            tool: ADAPTER.id, event: 'upload', action: 'block',
            items: [{ category: 'Unscannable file', count: findings.length, action: 'block' }],
            detail: `no sanitized copy returned for ${names}`, sent: false
          });
          return releaseFiles(batch, replay, false, 'scan-failed');
        }

        const what = `${hits} value(s) ${verb} ${names}` +
          (skipped.length
            ? `, ${skipped.length} unscannable ${skipped.length === 1 ? 'entry' : 'entries'} left as-is`
            : '');
        log(`  ↳ uploading sanitized copies — ${what}`);
        redactions += hits;
        return releaseFiles(cleaned, replay, true, 'sanitized', {
          names, what,
          record: {
            tool: ADAPTER.id, event: 'upload', action: sanitizeAction, items,
            detail: `${hits} value(s) ${verb} ${names}${catSuffix}${skippedSuffix}`
          }
        });
      }

      // 'warn' — the original goes up, but the user is told what was in it.
      log(`  ↳ sensitive data in ${names} — allowed by policy`);
      return releaseFiles(batch, replay, true, 'sensitive-allowed', {
        names, what: `${hits} sensitive value(s) still in ${names}`,
        record: {
          tool: ADAPTER.id, event: 'upload', action: 'warn', items,
          detail: `${hits} finding(s) in ${names}${catSuffix}${skippedSuffix}`
        }
      });
    }
  }

  /**
   * Archive entries the local host could not read and therefore left alone.
   *
   * Flattened out of the per-file verdicts and tagged with the archive they
   * came from: a batch upload otherwise produces a bare list of entry names
   * with nothing saying which zip each one was in.
   */
  function skippedIn(verdicts) {
    const out = [];
    for (const v of verdicts) {
      if (!v || !Array.isArray(v.skipped)) continue;
      for (const s of v.skipped) {
        if (s && s.name) out.push({ file: v.name || 'archive', name: s.name, reason: s.reason || '' });
      }
    }
    return out;
  }

  /** Those entries as one line for the action record. */
  function describeSkipped(list) {
    return list
      .map((s) => `${s.file}:${s.name}${s.reason ? ` (${s.reason})` : ''}`)
      .join('; ');
  }

  // How each of the host's four modes should be described. Only 'remove' takes
  // the value away; the rest leave something in its place, and saying "removed"
  // about a masked file overstates what was done to it.
  const SANITIZE_VERB = {
    mask: 'masked in',
    label: 'labelled in',
    hash: 'replaced with a pseudonym in',
    remove: 'removed from'
  };

  /**
   * Swap the flagged originals for the cleaned copies the local host returned.
   *
   * Returns a new array in the ORIGINAL order — the site may care which
   * attachment is which — or null if any cleaned copy is missing or unreadable,
   * because a half-sanitized batch is exactly the leak this gate exists to stop.
   */
  function swapInSanitized(batch, findings) {
    const cleanByName = new Map();
    for (const v of findings) {
      // `bytes` is what the streaming port delivers; `bytesBase64` is what a
      // whole-verdict reply carries. Either is a complete cleaned copy.
      if (!v.sanitized || !(v.sanitized.bytes || v.sanitized.bytesBase64)) return null;
      cleanByName.set(v.name, v.sanitized);
    }

    const out = [];
    for (const original of batch) {
      const clean = cleanByName.get(original.name);
      if (!clean) { out.push(original); continue; }   // this one came back clean
      try {
        const bytes = clean.bytes || base64ToBytes(clean.bytesBase64);
        out.push(new File([bytes], clean.name || original.name, {
          type: clean.mimeType || original.type || 'application/octet-stream',
          lastModified: Date.now()
        }));
      } catch (err) {
        warn(`could not rebuild the sanitized copy of "${original.name}": ${err && err.message}`);
        return null;
      }
    }
    return out;
  }

  // `files` is what gets handed back to the page — the originals on every path
  // except 'sanitized', where it is the cleaned copies instead.
  //
  // `info` carries what the status pill needs: `names` for the files involved
  // and `what` for the already-phrased summary of what was done to them. The
  // phrasing is built where the decision was made, because only that code knows
  // which redaction mode ran.
  //
  // `info.record` is a recordAction payload MINUS its `sent` flag, for the
  // paths that hand a file over. Those cannot honestly log `sent` before the
  // hand-back has been confirmed — doing that is what put "Replaced and sent:
  // Yes" in the history for files that never reached the page — so the write
  // happens here, once the answer is known. Blocking paths still record at the
  // decision, where `sent: false` is true by construction.
  async function releaseFiles(files, replay, allow, reason, info) {
    const { names, what, record } = info || {};

    if (!allow) {
      blockedUploads += files.length;
      updateBadge();
      statusDone(
        reason === 'flagged' ? `Upload blocked: ${names || 'file'} — not sent`
          : reason === 'sensitive' ? `Upload blocked: sensitive data in ${names || 'file'}`
            : `Upload blocked: could not scan (${reason})`,
        'blocked'
      );
      return false;
    }

    if (reason !== 'clean' && reason !== 'sanitized') log(`  ↳ releasing upload anyway (${reason})`);

    const ok = await handBack(files, replay);
    if (record) recordAction(Object.assign({}, record, { sent: ok }));
    updateBadge();

    if (!ok) {
      warn(`could not hand "${files.map((f) => f.name).join(', ')}" back to ${ADAPTER.label} — ` +
        'none of the upload routes put it on the page');
      statusDone('Could not re-attach the file — please pick it again', 'blocked');
    } else if (reason === 'clean') {
      statusDone(files.length === 1 ? 'Attachment cleared' : `${files.length} attachments cleared`, 'ok');
    } else if (reason === 'sanitized') {
      // The 'blocked' TONE, not statusAlert: nothing was blocked, but what the
      // site received is NOT the file the user picked and they are about to
      // send it, so it earns the red pill and the longer dwell.
      //
      // It has to be statusDone because statusBusy/statusDone are a ref-counted
      // pair — statusAlert deliberately does not decrement, so ending a gate
      // with one strands the counter above zero and leaves the console's ring
      // spinning for the rest of the session.
      statusDone(`Uploaded a sanitized copy — ${what}`, 'blocked');
    } else if (reason === 'clean-skipped') {
      // 'blocked' tone again: nothing was found and nothing was stopped, but
      // part of what just went up was never inspected, and that is not the
      // same as the quiet green "Attachment cleared".
      statusDone(`Uploaded — no findings, but ${what}`, 'blocked');
    } else if (reason === 'sensitive-allowed') {
      statusDone(`Uploaded with ${what}`, 'blocked');
    } else {
      statusDone(`Uploaded without a scan (${reason})`, 'blocked');
    }

    return ok;
  }

  function filesToDataTransfer(files) {
    const dt = new DataTransfer();
    for (const f of files) dt.items.add(f);
    return dt;
  }

  /**
   * Put `files` back on the page and CHECK that they landed.
   *
   * Replaying the original event is right when it works, but it assumes the
   * site still has a listener on the element the user used. Several do not:
   * the input is built for one pick, read synchronously, and detached — so by
   * the time a scan finishes, dispatching `change` on it reaches nobody. The
   * dispatch succeeds, the page shows no attachment, and the upload is lost
   * while the gate reports it sent. That silence is the bug; a route that
   * cannot be confirmed is treated as a route that failed.
   *
   * Drag-drop and paste are the fallbacks because a chat composer accepts both
   * from the user, so a listener for them is on the page whatever the picker
   * did.
   */
  async function handBack(files, replay) {
    const routes = [
      ['the original upload path', () => replay(files)],
      ['a drop on the composer', () => replayDrop(null, files)],
      ['a paste into the composer', () => replayPaste(null, files)]
    ];

    for (const [how, run] of routes) {
      let dispatched = false;
      try { dispatched = run() !== false; } catch (err) {
        log(`  ↳ ${how} threw: ${err && err.message}`);
      }
      if (!dispatched) continue;
      if (await attachmentsAppear(files)) {
        log(`  ↳ re-attached via ${how}`);
        return true;
      }
      log(`  ↳ ${how} left nothing on the page — trying the next route`);
    }
    return false;
  }

  /**
   * Poll until every file is showing on the page, or the budget runs out.
   *
   * A false negative here is the expensive direction: it escalates to another
   * route and attaches the file twice. So before giving up, the whole page gets
   * one look — too costly to poll on a long conversation, cheap enough once,
   * and it covers a site that renders its chip somewhere unexpected.
   */
  async function attachmentsAppear(files) {
    const deadline = Date.now() + REATTACH_CONFIRM_MS;
    for (;;) {
      if (files.every((f) => attachmentShowing(f.name))) return true;
      if (Date.now() >= deadline) break;
      await new Promise((r) => setTimeout(r, REATTACH_POLL_MS));
    }
    const page = normalizeFileName(pageTextOutsideOurUi(document.body));
    return files.every((f) => page.includes(normalizeFileName(f.name)));
  }

  /**
   * Is this file visible as an attachment?
   *
   * The adapter's card selectors first. The fallback is a text search of the
   * composer's own region rather than the document: every one of these tools
   * prints the file name in its chip, but they disagree on what the chip IS,
   * and scoping the search keeps an unrelated mention of the name elsewhere on
   * the page from reading as a successful attach.
   */
  /**
   * `root`'s text with our own overlays taken out.
   *
   * Without this the gate could confirm a hand-back against its own status
   * pill: "Scanning “sample-invoice.pdf” before upload…" contains the file
   * name, sits in document.body, and reads exactly like the site having
   * accepted the file. That is what reported a lost Grok upload as sent.
   */
  function pageTextOutsideOurUi(root) {
    if (!root) return '';
    const ours = OUR_UI_IDS
      .map((id) => (document.getElementById ? document.getElementById(id) : null))
      .filter(Boolean);
    if (!ours.length || !root.children) return root.textContent || '';

    let out = '';
    for (const child of root.children) {
      if (ours.includes(child)) continue;
      out += child.textContent || '';
    }
    return out;
  }

  function attachmentShowing(name) {
    const target = normalizeFileName(name);
    if (!target) return false;

    try {
      for (const el of deepQueryAllOf(ADAPTER.attachmentCard)) {
        const raw = (el.getAttribute && el.getAttribute('aria-label')) || el.textContent || '';
        if (normalizeFileName(raw).includes(target)) return true;
      }

      const composer = currentComposer || findComposer();
      let scope = composer && composer.closest
        ? (composer.closest('form') || composer.parentElement)
        : null;
      // Stopping at <body> keeps the walk on the site's own markup. Reaching it
      // on a shallow page would drag our overlays into the comparison, which is
      // the same false positive from the other direction.
      for (let up = 0; scope && scope.parentElement && scope.parentElement !== document.body && up < 3; up++) {
        scope = scope.parentElement;
      }
      if (!scope || scope === document.body) return false;
      return normalizeFileName(scope.textContent || '').includes(target);
    } catch (_) {
      // A detached node or an exotic DOM must not decide the hand-back failed.
      return false;
    }
  }

  function replayFileInput(input, files) {
    try {
      input.files = filesToDataTransfer(files).files;
    } catch (err) {
      log(`  ↳ could not restore input.files: ${err && err.message}`);
      return false;
    }
    bypassFileEvents = true;
    try {
      input.dispatchEvent(new Event('input', { bubbles: true }));
      input.dispatchEvent(new Event('change', { bubbles: true }));
      return true;
    } finally {
      bypassFileEvents = false;
    }
  }

  function replayDrop(target, files, clientX, clientY) {
    const node = target || currentComposer || findComposer() || document.body;

    // A bare `drop` is enough for a site that only listens for that one, but
    // plenty of dropzones arm themselves on dragenter/dragover and ignore a
    // drop they never saw coming. Sending the whole sequence costs nothing on
    // the sites that do not care.
    const at = dropPoint(node, clientX, clientY);
    const dt = filesToDataTransfer(files);

    bypassFileEvents = true;
    try {
      for (const type of ['dragenter', 'dragover', 'drop']) {
        node.dispatchEvent(new DragEvent(type, {
          bubbles: true, cancelable: true, composed: true,
          dataTransfer: dt, clientX: at.x, clientY: at.y
        }));
      }

      // Balance the dragenter.
      //
      // A site's "drop a file here" overlay is usually driven by a counter that
      // dragenter increments and dragleave decrements, and a drop does not
      // always reset it. Ours is the only dragenter that page ever saw, so
      // without this the overlay stays up over the conversation for good — the
      // upload works and the UI looks wedged, which is worse than either.
      //
      // After the drop, never before: a dropzone that has been told the drag
      // left will ignore the drop that follows.
      for (const type of ['dragleave', 'dragend']) {
        node.dispatchEvent(new DragEvent(type, {
          bubbles: true, cancelable: true, composed: true,
          dataTransfer: new DataTransfer(), clientX: at.x, clientY: at.y
        }));
      }
      return true;
    } catch (err) {
      log(`  ↳ could not replay drop: ${err && err.message}`);
      return false;
    } finally {
      bypassFileEvents = false;
    }
  }

  // Where the synthetic drop lands. The original coordinates when we have them
  // (a real drag), otherwise the middle of the composer — a dropzone that
  // hit-tests the point has to be given one inside itself.
  function dropPoint(node, clientX, clientY) {
    if (typeof clientX === 'number' && typeof clientY === 'number') {
      return { x: clientX, y: clientY };
    }
    try {
      const r = node.getBoundingClientRect();
      if (r && (r.width || r.height)) {
        return { x: r.left + r.width / 2, y: r.top + r.height / 2 };
      }
    } catch (_) { /* detached node */ }
    return { x: 0, y: 0 };
  }

  function replayPaste(target, files) {
    const node = target || currentComposer || findComposer();
    if (!node) return false;
    bypassFileEvents = true;
    try {
      node.dispatchEvent(new ClipboardEvent('paste', {
        bubbles: true, cancelable: true, composed: true,
        clipboardData: filesToDataTransfer(files)
      }));
      return true;
    } catch (err) {
      log(`  ↳ could not replay paste: ${err && err.message}`);
      return false;
    } finally {
      bypassFileEvents = false;
    }
  }

  // How big a file each engine will look at.
  //
  // These are two different limits for two different reasons. The server has to
  // receive the whole upload over HTTP and hold it while ClamAV reads it; the
  // local host writes it straight to a temp file and streams it back, and
  // advertises its own cap (500 MB by default) over the protocol. Applying the
  // server's 10 MB to the local engine is what made an ordinary document come
  // back "unscanned (too-large)" from a host that would have taken it happily.
  function sizeCapFor(engine) {
    if (engine !== 'native') return { bytes: MAX_FILE_BYTES, why: 'the DLP server' };
    // nativeMaxBytes is what the host itself reported, mirrored into storage by
    // the worker. Until it has been read once, assume the host's default cap
    // rather than "no limit" (a wrong guess upwards is a long hold that then
    // fails) or the server's 20 MB (which would refuse ordinary documents).
    return nativeMaxBytes
      ? { bytes: nativeMaxBytes, why: 'the local host' }
      : { bytes: NATIVE_DEFAULT_MAX_BYTES, why: 'the local host (cap not yet known)' };
  }

  async function processFile(file, via, alive) {
    uploads++;
    log(`FILE via ${via}: "${file.name}" (${file.size} bytes)`);
    updateBadge();

    const cap = sizeCapFor(fileScanEngine);
    if (file.size > cap.bytes) {
      log(`  ↳ over ${cap.bytes} bytes — not scanned`);
      // Say which limit and what the file is, or "too-large" leaves the user
      // guessing whether to shrink the file or change a setting.
      return trackScan({
        ok: false, kind: 'file', name: file.name, unscanned: true,
        error: `too large for ${cap.why} (${fmtBytes(file.size)} > ${fmtBytes(cap.bytes)})`
      });
    }

    return trackScan(streamFileToWorker(file, alive));
  }

  const fmtBytes = (n) => (n >= 1048576 ? `${(n / 1048576).toFixed(1)} MB`
    : n >= 1024 ? `${Math.round(n / 1024)} KB` : `${n} B`);

  /**
   * What the spinner says while the local host grinds through a big file.
   *
   * Minutes of a frozen "Scanning…" is what made this look hung even when it
   * was working, so the elapsed count is the point: it is the only thing on
   * screen that distinguishes slow from stuck.
   */
  function progressText(file, m) {
    const secs = Math.round((m && m.elapsedMs ? m.elapsedMs : 0) / 1000);
    const at = secs >= 60 ? `${Math.floor(secs / 60)}m ${secs % 60}s` : `${secs}s`;
    return `Redacting “${file.name}” locally… (${at})`;
  }

  /**
   * Send one file to the worker and wait for its verdict.
   *
   * A long-lived port rather than a single sendMessage, because both directions
   * can be large: the file goes up and — on the local engine — a whole cleaned
   * copy comes back. Putting either in one message means building the entire
   * thing as one base64 string in memory first and hoping it fits, which is a
   * ceiling that has nothing to do with what either engine can actually handle.
   * Slices of `TRANSFER_CHUNK` cost one chunk of overhead at a time instead.
   */
  function streamFileToWorker(file, alive) {
    const meta = { name: file.name, mimeType: file.type, size: file.size, policies: POLICY.enginePolicies() };
    // Every sign of life — a byte sent, a beat from the host, a slice of the
    // cleaned copy — pushes the gate's idle deadline out.
    const beat = (alive && alive.beat) ? () => alive.beat() : () => {};

    return new Promise((resolve) => {
      let settled = false;
      let port = null;

      const settle = (verdict) => {
        if (settled) return;
        settled = true;
        try { if (port) port.disconnect(); } catch (_) { /* already gone */ }
        resolve(verdict);
      };
      const fail = (error) => settle({
        ok: false, kind: 'file', name: file.name, unscanned: true, error: String(error)
      });

      try {
        port = chrome.runtime.connect({ name: FILE_SCAN_PORT });
      } catch (error) {
        return fail(error);                     // extension reloaded under us
      }

      // The cleaned copy arrives after the verdict, in the same chunks the
      // worker received it in, so it is never one giant message either.
      //
      // Each chunk is decoded on its own. Base64 of a slice carries its own
      // padding, so joining the STRINGS and decoding once would corrupt every
      // file whose chunks are not exact multiples of three bytes.
      let verdict = null;
      const cleanParts = [];

      port.onMessage.addListener((m) => {
        if (!m) return;
        beat();
        // Pure liveness, forwarded from the local host while it rewrites the
        // file. No verdict in it — its whole job is to stop the clock running.
        if (m.type === 'progress') return statusStillBusy(progressText(file, m));
        if (m.type === 'verdict') { verdict = m.verdict; if (!m.hasClean) settle(verdict); }
        else if (m.type === 'clean') cleanParts.push(base64ToBytes(m.data));
        else if (m.type === 'done') {
          if (verdict && verdict.sanitized) verdict.sanitized.bytes = joinBytes(cleanParts);
          settle(verdict || { ok: false, kind: 'file', name: file.name, unscanned: true, error: 'no verdict' });
        } else if (m.type === 'error') {
          fail(m.error || 'scan failed');
        }
      });

      // Covers the worker being killed mid-scan as well as an ordinary close;
      // without it a dropped port leaves the upload gate holding the file until
      // its timeout, which the user sees as the page having swallowed the click.
      port.onDisconnect.addListener(() => fail(
        (chrome.runtime.lastError && chrome.runtime.lastError.message) || 'the scan was interrupted'
      ));

      (async () => {
        const policies = POLICY && typeof POLICY.enginePolicies === 'function'
          ? POLICY.enginePolicies()
          : undefined;
        port.postMessage({ type: 'begin', tool: ADAPTER.id, file: meta, policies });
        for (let offset = 0; offset < file.size; offset += TRANSFER_CHUNK) {
          if (settled) return;                  // verdict already in, or failed
          const data = await readSliceAsBase64(file.slice(offset, offset + TRANSFER_CHUNK));
          if (settled) return;
          port.postMessage({ type: 'chunk', data });
          beat();
        }
        if (!settled) port.postMessage({ type: 'end' });
      })().catch((err) => fail((err && err.message) || err));
    });
  }

  function readSliceAsBase64(blob) {
    return new Promise((resolve, reject) => {
      const r = new FileReader();
      r.onerror = () => reject(r.error || new Error('read failed'));
      r.onload = () => {
        const res = String(r.result || '');
        const comma = res.indexOf(',');
        resolve(comma >= 0 ? res.slice(comma + 1) : res);
      };
      r.readAsDataURL(blob);
    });
  }

  function base64ToBytes(b64) {
    const bin = atob(b64 || '');
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function joinBytes(parts) {
    let total = 0;
    for (const p of parts) total += p.length;
    const out = new Uint8Array(total);
    let at = 0;
    for (const p of parts) { out.set(p, at); at += p.length; }
    return out;
  }

  // Registers a FILE scan so a submit waits for one it did not start itself.
  function trackScan(work) {
    const scan = Promise.resolve(work);
    pendingScans.add(scan);
    scan.then(() => pendingScans.delete(scan), () => pendingScans.delete(scan));
    return scan;
  }

  // =======================================================================
  // THE single integration point for PROMPT TEXT — one message, one verdict.
  // Files go through streamFileToWorker() instead, because they are too big to
  // put in a message and the local engine sends a whole file back.
  // =======================================================================
  function forwardToPiiService(payload) {
    // Prompt text is scanned on this machine by the local engine, which
    // applies policy itself — so it is handed the same policy set this page
    // will evaluate the verdict with. Without it the engine would treat every
    // detector as ungoverned and strip every hit, including warn-only ones.
    if (payload.kind === 'text' && !payload.policies && POLICY && typeof POLICY.enginePolicies === 'function') {
      payload = Object.assign({}, payload, { policies: POLICY.enginePolicies() });
    }

    const request = new Promise((resolve) => {
      try {
        chrome.runtime.sendMessage({ type: 'AI_DLP_FORWARD', payload }, (response) => {
          const err = chrome.runtime.lastError;   // reading it suppresses console noise
          resolve(err
            ? { ok: false, kind: payload.kind, error: err.message }
            : (response || { ok: false, kind: payload.kind, error: 'no response' }));
        });
      } catch (error) {
        resolve({ ok: false, kind: payload.kind, error: String(error) });
      }
    });

    // Text scans are tracked by scanTextFor (one at a time, by exact text), not
    // in pendingScans — the submit gate waits for the text it is sending, not
    // for every scan of every earlier draft.
    if (payload.kind !== 'text') return trackScan(request);
    request.then((v) => cacheVerdict(payload.text, v), () => {});
    return request;
  }

  /**
   * The verdict for exactly `text`, without a duplicate request: a cached
   * verdict, else the scan of this same text already running, else a new
   * scan. Never rejects (forwardToPiiService resolves failures as verdicts).
   */
  function scanTextFor(text, event) {
    const cached = cachedVerdict(text);
    if (cached) return Promise.resolve(cached);
    if (inflightText && inflightText.text === text) return inflightText.scan;

    const scan = forwardToPiiService({ tool: ADAPTER.id, kind: 'text', event, text });
    const entry = { text, scan };
    inflightText = entry;
    scan.then(() => {
      if (inflightText === entry) inflightText = null;
      // Typing went on while this ran: scan where the text is NOW, once,
      // rather than every draft in between.
      if (rescanWanted && !inflightText) {
        rescanWanted = false;
        const el = currentComposer || findComposer();
        if (el) prescanText(readText(el), 'input-idle');
      }
    });
    return scan;
  }

  /**
   * Scan ahead of a send (typing pause, paste) so the verdict is usually
   * ready when the user presses Enter. While a scan of OTHER text is running
   * it only notes that a rescan is wanted: the host answers in order, and a
   * queue of stale drafts would sit between the user and their send.
   */
  function prescanText(text, event) {
    if (!text || !text.trim() || cachedVerdict(text)) return;
    if (inflightText && inflightText.text !== text) { rescanWanted = true; return; }
    scanTextFor(text, event);
  }

  function cacheVerdict(text, verdict) {
    if (!text || !verdict || verdict.ok === false) return;
    verdictCache.set(text, { verdict, at: Date.now() });
    if (verdictCache.size > 20) {
      let oldestKey = null, oldestAt = Infinity;
      for (const [k, v] of verdictCache) if (v.at < oldestAt) { oldestAt = v.at; oldestKey = k; }
      if (oldestKey !== null) verdictCache.delete(oldestKey);
    }
  }

  function cachedVerdict(text) {
    const hit = verdictCache.get(text);
    if (!hit) return null;
    if (Date.now() - hit.at > VERDICT_TTL_MS) { verdictCache.delete(text); return null; }
    return hit.verdict;
  }

  // Waits for every tracked scan. Loops because draining one batch can enqueue
  // another (a file whose read finished while we waited).
  async function drainPendingScans(maxRounds = 10) {
    const collected = [];
    for (let round = 0; round < maxRounds && pendingScans.size; round++) {
      const settled = await Promise.allSettled([...pendingScans]);
      for (const s of settled) {
        collected.push(s.status === 'fulfilled' ? s.value : { ok: false, error: String(s.reason) });
      }
    }
    return collected;
  }

  function withTimeout(promise, ms) {
    return new Promise((resolve) => {
      let done = false;
      const timer = setTimeout(() => { if (!done) { done = true; resolve({ timedOut: true }); } }, ms);
      promise.then(
        (value) => { if (!done) { done = true; clearTimeout(timer); resolve({ value }); } },
        (error) => { if (!done) { done = true; clearTimeout(timer); resolve({ value: [{ ok: false, error: String(error) }] }); } }
      );
    });
  }

  /**
   * Like withTimeout, but `ms` is how long the work may go SILENT rather than
   * how long it may take. `arm(beat)` hands back the reset function so whoever
   * is doing the work can say "still here" and push the deadline out.
   *
   * This is what lets a seven-minute redaction finish. On a fixed deadline it
   * could not: the gate gave up at two minutes, released the original, and the
   * cleaned copy arrived five minutes later to a caller that had gone.
   */
  function withIdleTimeout(promise, ms, arm) {
    return new Promise((resolve) => {
      let done = false;
      let timer = null;
      const beat = () => {
        if (done) return;
        clearTimeout(timer);
        timer = setTimeout(() => { if (!done) { done = true; resolve({ timedOut: true }); } }, ms);
      };
      const stop = () => { done = true; clearTimeout(timer); };
      beat();
      if (typeof arm === 'function') arm(beat);
      promise.then(
        (value) => { if (!done) { stop(); resolve({ value }); } },
        (error) => { if (!done) { stop(); resolve({ value: [{ ok: false, error: String(error) }] }); } }
      );
    });
  }

  function reportOutOfBandBlock(msg) {
    const byCategory = new Map();
    for (const m of msg.matches || []) {
      const action = m.action || POLICY.actionFor(m.pattern || 'Sensitive data');
      if (action !== 'block' || approved.has(m.value)) continue;
      const key = m.pattern || 'Sensitive data';
      if (!byCategory.has(key)) {
        byCategory.set(key, {
          category: key, count: 0, action: 'block',
          policyId: m.policyId || null,
          policyName: m.policyName || null,
          source: m.source || 'regex'
        });
      }
      byCategory.get(key).count++;
    }
    const items = [...byCategory.values()];
    if (!items.length) return;
    recordAction({
      tool: ADAPTER.id,
      event: msg.event || 'input-idle',
      action: 'block',
      items,
      detail: '',
      sent: false,
      llm: msg.llm
    });
    const what = describeItems(items);
    log(`  ↳ blocked content detected out of band — ${what}`);
    statusAlert(`Blocked content detected (${what}) — remove before sending`);
  }

  // =======================================================================
  // Redaction — remove ONLY the matched spans, keep the rest of the prompt.
  // Strips by VALUE rather than pasting back the server's sanitised text, so
  // anything typed while the scan was in flight survives.
  // =======================================================================
  chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    if (msg && msg.action === 'REDACT_TEXT') {
      // A held paste is cleaned before it ever reaches the page and records
      // its own history entry; editing the box for it again would only double
      // the report.
      if (msg.event === 'paste-hold') {
        sendResponse({ success: true, removed: 0 });
        return false;
      }
      // A value the user chose to keep must not be stripped again by the next
      // typing scan. The submit gate re-checks it against policy regardless.
      // A value under a `block` policy stays in the box: block holds the
      // prompt for the user to fix, it does not edit it. The host's
      // removedValues include block values, and stripping them here let a
      // second Enter send the rest of a blocked prompt (K-9).
      const blockedValues = new Set((msg.matches || [])
        .filter((m) => m && m.value && (m.action || POLICY.actionFor(m.pattern)) === 'block')
        .map((m) => m.value));
      const subs = asSubs(msg.removedValues, msg.replacements)
        .filter((x) => !approved.has(x.value) && !blockedValues.has(x.value));
      const beforeEdit = readText(findComposer());
      redactComposerWithRetry(subs)
        .then((changed) => {
          if (changed) {
            holdForReview(beforeEdit, readText(findComposer()), subs, findingsFromMatches(msg, subs));
            showReview();
          }
          // This path is reached by typing and pasting, which have no submit
          // gate waiting on them. Nothing here used to record or report, so an
          // edit made while the user typed silently rewrote their prompt: no
          // history entry, no status, no badge. Only report when the edit
          // actually landed — a failed one already raises its own alert.
          if (changed) reportOutOfBandEdit(msg);
          else if (!gateInFlight && msg.event !== 'submit' && (msg.matches || []).some(
            (m) => (m.action || POLICY.actionFor(m.pattern)) === 'block' && !approved.has(m.value)
          )) {
            reportOutOfBandBlock(msg);
          }
          sendResponse({ success: true, removed: changed });
        })
        .catch((err) => sendResponse({ success: false, error: err.message }));
      return true;
    }

    if (msg && msg.action === 'REMOVE_FILE') {
      removeFileFromChatUI(msg.fileName)
        .then(() => sendResponse({ success: true }))
        .catch((err) => sendResponse({ success: false, error: err.message }));
      return true;
    }
  });

  // Everything below works on SUBSTITUTIONS — [{ value, with }] — so a removal
  // and a replacement are the same operation with a different right-hand side.
  // A removal is just `with: ''`.
  //
  // Longest value first. Two detectors can match overlapping text — a UPI
  // handle is the front of an email address ("a.b@ksd" inside "a.b@ksd.co") —
  // and applying the shorter one first would leave the tail (".co") behind and
  // stop the longer one from ever matching.
  const asSubs = (values, replacements) => [
    ...(values || []).filter((v) => v && v.length).map((v) => ({ value: v, with: '' })),
    ...(replacements || []).filter((r) => r && r.value).map((r) => ({ value: r.value, with: r.with || '' }))
  ].sort((a, b) => b.value.length - a.value.length);

  function applySubs(text, subs) {
    let out = text;
    for (const s of subs) out = out.split(s.value).join(s.with);
    return out;
  }

  const containsAny = (text, subs) => subs.some((s) => text.includes(s.value));

  // Deleting next to a space in a contenteditable turns that space into a
  // non-breaking one, so an edited box never compares equal byte for byte.
  function sameText(a, b) {
    const norm = (t) => String(t || '').replace(/\u00a0/g, ' ').trimEnd();
    return norm(a) === norm(b);
  }

  // Rich editors rebuild line breaks their own way, so compare what was typed.
  const sameLetters = (a, b) => String(a || '').replace(/\s+/g, '') === String(b || '').replace(/\s+/g, '');

  // The paste path can produce a verdict before the text has landed in the DOM.
  async function redactComposerWithRetry(subs, maxAttempts = 5, delay = 250) {
    if (!subs.length) return 0;
    for (let attempt = 0; attempt < maxAttempts; attempt++) {
      const changed = redactComposer(subs);
      if (changed) return changed;

      const text = readText(findComposer());
      if (!text || !text.trim()) return 0;            // box already empty
      await new Promise((r) => setTimeout(r, delay));
    }

    // Sensitive text is still in the box. The submit gate refuses to send in
    // this state, so nothing leaks — but the user is left looking at a prompt
    // they cannot send, and that needs to be visible rather than silent.
    const el = findComposer();
    const stillThere = containsAny(readText(el), subs);
    if (stillThere) {
      warn(
        `could not remove sensitive text on ${ADAPTER.label} — its editor keeps restoring it. ` +
        `The prompt will stay blocked; clear the box manually.`,
        // Printed so a failure report identifies the element we are holding —
        // a wrapper whose text is shorter than what is on screen is the usual
        // cause, and guessing at it from a screenshot wastes a round trip.
        describeComposer(el)
      );
      statusAlert('Sensitive data could not be removed automatically — please clear the box');
    }
    return 0;
  }

  function redactComposer(subs) {
    const el = findComposer();
    if (!el) return 0;

    const before = readText(el);
    const present = subs.filter((s) => before.includes(s.value));
    if (!present.length) return 0;

    const expected = applySubs(before, present);
    suppressInputUntil = Date.now() + SUPPRESS_INPUT_MS;

    for (const s of present) substituteOccurrences(el, s.value, s.with);
    if (containsAny(readText(el), present)) replaceAllText(el, expected);

    const after = readText(el);
    suppressInputUntil = Date.now() + SUPPRESS_INPUT_MS;

    clearTimeout(inputDebounceTimer);
    inputDebounceTimer = null;

    // VERIFY. Some editors (Lexical, and M365 Copilot's) accept the edit and
    // then restore their own state from a virtual model, so the command
    // "succeeds" while the text on screen never changes. Claiming success there
    // would leave sensitive text sitting in the box while we report it removed.
    if (containsAny(after, present)) {
      log(`redaction did not stick (${before.length} → ${after.length} chars)`);
      return 0;                                  // let the retry loop try again
    }

    buffers.set(el, after);
    redactions += present.length;
    const swapped = present.filter((s) => s.with).length;
    log(
      `REDACTED ${present.length} span(s)` +
      (swapped ? ` (${swapped} replaced with a placeholder)` : '') +
      ` → ${before.length} → ${after.length} chars`
    );
    updateBadge();
    return present.length;
  }

  // Select the exact range and let the browser delete it, so the page's editor
  // sees a normal beforeinput/input pair and keeps its state and undo in step.
  // Delete when `replacement` is empty, swap when it isn't. Kept as one
  // function because the hard part — finding the span inside whatever editor
  // this is — is identical either way, and two copies would drift.
  function substituteOccurrences(el, value, replacement, maxHits = 50) {
    const swap = replacement || '';

    if (el.tagName === 'TEXTAREA' || el.tagName === 'INPUT') {
      let idx;
      let from = 0;
      for (let i = 0; i < maxHits && (idx = el.value.indexOf(value, from)) >= 0; i++) {
        el.focus();
        el.setSelectionRange(idx, idx + value.length);
        if (!document.execCommand(swap ? 'insertText' : 'delete', false, swap)) {
          el.value = el.value.slice(0, idx) + swap + el.value.slice(idx + value.length);
          el.dispatchEvent(new Event('input', { bubbles: true }));
        }
        // Resume past what we just wrote. Searching from 0 again would re-find
        // the replacement if a token ever contained the original value, and
        // spin until maxHits.
        from = idx + swap.length;
      }
      return;
    }

    for (let i = 0; i < maxHits; i++) {
      const hit = findInTextNodes(el, value);
      if (!hit) return;

      const range = document.createRange();
      range.setStart(hit.node, hit.index);
      range.setEnd(hit.node, hit.index + value.length);

      el.focus();
      selectRange(range);
      if (!document.execCommand(swap ? 'insertText' : 'delete', false, swap)) {
        range.deleteContents();
        if (swap) range.insertNode(document.createTextNode(swap));
        el.dispatchEvent(new Event('input', { bubbles: true }));
        return;
      }
    }
  }

  // ProseMirror (claude.ai) reads the selection on selectionchange, which the
  // browser fires only after this script is done. Without telling it now, text
  // that should replace a whole line or box is inserted at the old cursor.
  function selectRange(range) {
    const sel = window.getSelection();
    sel.removeAllRanges();
    sel.addRange(range);
    document.dispatchEvent(new Event('selectionchange'));
  }

  function findInTextNodes(root, value) {
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
    let node;
    while ((node = walker.nextNode())) {
      const index = (node.nodeValue || '').indexOf(value);
      if (index >= 0) return { node, index };
    }
    return null;
  }

  function fireInput(el) {
    el.dispatchEvent(new Event('input', { bubbles: true, composed: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
  }

  // Replace the whole box, escalating until the text actually changes.
  // execCommand alone is not enough: a controlled editor can report success and
  // then re-render its own state over the top, which is exactly what M365
  // Copilot does — so every step verifies before giving up.
  function replaceAllText(el, newText) {
    const isField = el.tagName === 'TEXTAREA' || el.tagName === 'INPUT';
    const before = readText(el);
    const changed = () => readText(el) !== before;

    const selectAll = () => {
      el.focus();
      if (isField) { el.setSelectionRange(0, el.value.length); return; }
      const range = document.createRange();
      range.selectNodeContents(el);
      selectRange(range);
    };

    const overwrite = () => {
      if (newText) document.execCommand('insertText', false, newText);
      else document.execCommand('delete');      // insertText with '' is a no-op
    };

    // 1. Native editing command over our own selection — preferred: keeps the
    //    editor's state and undo stack in step.
    selectAll();
    overwrite();
    if (sameLetters(readText(el), newText)) return true;
    if (changed()) {
      // It edited the box but did not replace it. Empty it, then insert.
      selectAll();
      document.execCommand('delete');
      if (newText) document.execCommand('insertText', false, newText);
      return true;
    }

    // 2. Same, but let the browser build the selection. Model-backed editors
    //    (Lexical, Fluent) sometimes only sync their internal selection from
    //    the browser's own selectAll, and ignore a range we constructed.
    try {
      el.focus();
      document.execCommand('selectAll');
      overwrite();
      if (changed()) return true;
    } catch (_) { /* fall through */ }

    // 3. Paste. An editor that ignores every other programmatic edit still has
    //    to implement paste properly, so this is the one channel M365 Copilot's
    //    Fluent editor reliably honours. onPaste ignores it because
    //    suppressInputUntil is set for the duration of the redaction.
    try {
      selectAll();
      const dt = new DataTransfer();
      dt.setData('text/plain', newText);
      el.dispatchEvent(new ClipboardEvent('paste', {
        bubbles: true, cancelable: true, composed: true, clipboardData: dt
      }));
      if (changed()) return true;
    } catch (_) { /* fall through */ }

    // 2. React-style controlled field: assigning .value is swallowed because
    //    React tracks the last value it set. Going through the prototype's
    //    native setter defeats that, then the input event syncs React's state.
    if (isField) {
      try {
        const proto = el.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
        const setter = Object.getOwnPropertyDescriptor(proto, 'value').set;
        setter.call(el, newText);
        fireInput(el);
        if (changed()) return true;
      } catch (_) { /* fall through */ }
    }

    // 3. Blunt DOM write. Uses textContent, never innerHTML — pages like M365
    //    enforce Trusted Types, which would reject an HTML assignment.
    if (isField) el.value = newText;
    else el.textContent = newText;
    fireInput(el);

    return changed();
  }

  // ---- pulling an attachment back out (backstop) -------------------------
  const normalizeFileName = (name) => name.replace(/\(\d+\)/g, '').trim();

  function findAttachmentElements(fileName) {
    const target = normalizeFileName(fileName);
    return deepQueryAllOf(ADAPTER.attachmentCard).filter((el) => {
      const label = el.getAttribute('aria-label') || el.textContent || '';
      return normalizeFileName(label) === target;
    });
  }

  function findRemoveButton(card) {
    for (const scope of [card.closest && card.closest('[role="group"]'), card.parentElement, card]) {
      if (!scope) continue;
      for (const sel of ADAPTER.removeButton) {
        const btn = scope.querySelector && scope.querySelector(sel);
        if (btn) return btn;
      }
      const all = scope.querySelectorAll ? scope.querySelectorAll('button') : [];
      for (const b of all) {
        const t = (b.textContent || '').trim();
        if (t === '×' || t === '✕' || t === 'X') return b;
      }
    }
    return null;
  }

  async function removeFileFromChatUI(fileName, maxAttempts = 10, delay = 500) {
    for (let attempt = 0; attempt < maxAttempts; attempt++) {
      const cards = findAttachmentElements(fileName);
      if (cards.length) {
        for (const card of cards) {
          const btn = findRemoveButton(card);
          if (btn) btn.click(); else card.remove();
        }
        return;
      }
      await new Promise((r) => setTimeout(r, delay));
    }
    log(`could not remove attachment "${fileName}"`);
  }

  // =======================================================================
  // Status pill
  // =======================================================================
  const STATUS_STYLE_ID = '__ai_dlp_status_style__';
  // The pill names the file it is scanning, and the console mirrors that. Both
  // live in document.body, so anything reading the page for the file name has
  // to be able to tell our own UI apart from the site's.
  const STATUS_EL_ID = '__ai_dlp_status__';
  const OUR_UI_IDS = [STATUS_EL_ID, '__aidlp_console__'];
  let statusEl = null;
  let statusHideTimer = null;
  let busyOps = 0;

  function ensureStatusStyle() {
    if (document.getElementById(STATUS_STYLE_ID)) return;
    const style = document.createElement('style');
    style.id = STATUS_STYLE_ID;
    style.textContent =
      `@keyframes __ai_dlp_spin__{to{transform:rotate(360deg)}}` +
      `@keyframes __ai_dlp_in__{from{opacity:0;transform:translate(-50%,8px)}to{opacity:1;transform:translate(-50%,0)}}`;
    (document.head || document.documentElement).appendChild(style);
  }

  function ensureStatusEl() {
    if (!SHOW_STATUS_UI || !document.body) return null;
    if (statusEl && statusEl.isConnected) return statusEl;

    ensureStatusStyle();
    statusEl = document.createElement('div');
    statusEl.id = STATUS_EL_ID;
    Object.assign(statusEl.style, {
      position: 'fixed', bottom: '96px', left: '50%', transform: 'translate(-50%,0)',
      zIndex: '2147483647', display: 'flex', alignItems: 'center', gap: '10px',
      padding: '10px 16px', borderRadius: '999px',
      font: '13px/1.4 -apple-system,Segoe UI,system-ui,sans-serif', color: '#fff',
      background: 'rgba(20,22,26,.96)', boxShadow: '0 6px 24px rgba(0,0,0,.45)',
      border: '1px solid rgba(255,255,255,.12)', pointerEvents: 'none',
      maxWidth: '70vw', animation: '__ai_dlp_in__ .18s ease-out'
    });
    document.body.appendChild(statusEl);
    return statusEl;
  }

  function renderStatus(text, tone) {
    const el = ensureStatusEl();
    if (!el) return;

    const accent = tone === 'blocked' ? '#ff6b6b' : tone === 'warn' ? '#f2b84b'
      : tone === 'ok' ? '#10a37f' : '#8ab4f8';
    el.style.borderColor = tone === 'blocked' ? 'rgba(255,107,107,.55)'
      : tone === 'warn' ? 'rgba(242,184,75,.55)' : 'rgba(255,255,255,.12)';
    el.textContent = '';

    const mark = document.createElement('span');
    if (tone === 'busy') {
      Object.assign(mark.style, {
        width: '14px', height: '14px', flex: '0 0 auto', borderRadius: '50%',
        border: '2px solid rgba(255,255,255,.25)', borderTopColor: accent,
        animation: '__ai_dlp_spin__ .7s linear infinite'
      });
    } else {
      Object.assign(mark.style, {
        width: '10px', height: '10px', flex: '0 0 auto', borderRadius: '50%', background: accent
      });
    }
    el.appendChild(mark);

    const label = document.createElement('span');
    label.textContent = text;
    el.appendChild(label);
    el.style.display = 'flex';
  }

  function hideStatus() {
    clearTimeout(statusHideTimer);
    statusHideTimer = null;
    if (statusEl) statusEl.style.display = 'none';
  }

  // Mirrored to the console pill so the same information is visible whether or
  // not the panel is open.
  function mirrorToPanel(text, tone) {
    try { if (globalThis.AIDLP_PANEL) globalThis.AIDLP_PANEL.status(text, tone); } catch (_) {}
  }

  function statusBusy(text) {
    busyOps++;
    clearTimeout(statusHideTimer);
    statusHideTimer = null;
    renderStatus(text, 'busy');
    mirrorToPanel(text, 'busy');
  }

  // Retitles the spinner a gate has ALREADY raised. Like statusAlert below, it
  // must not touch busyOps: it is an update to one gate's message, not a second
  // gate starting, and counting it would leave the spinner up for good once the
  // gate that owns it finishes.
  function statusStillBusy(text) {
    if (busyOps === 0) return;                 // nothing is holding a gate open
    renderStatus(text, 'busy');
    mirrorToPanel(text, 'busy');
  }

  // Out-of-band message that is not part of a gate's start/finish pair, so it
  // must NOT touch busyOps or it would unbalance the spinner ref-count.
  function statusAlert(text) {
    renderStatus(text, 'blocked');
    clearTimeout(statusHideTimer);
    statusHideTimer = setTimeout(hideStatus, 6000);
  }

  // Ref-counted so one finishing gate cannot hide another's spinner.
  function statusDone(text, tone) {
    busyOps = Math.max(0, busyOps - 1);
    if (text) {
      renderStatus(text, tone || 'ok');
      mirrorToPanel(text, tone || 'ok');
      clearTimeout(statusHideTimer);
      statusHideTimer = setTimeout(hideStatus, tone === 'blocked' || tone === 'warn' ? 6000 : 1800);
      return;
    }
    if (busyOps === 0) { hideStatus(); mirrorToPanel(null); }
  }

  // =======================================================================
  // Capability probe
  // =======================================================================
  const PROBE_DELAYS_MS = [400, 1200, 3000, 6000, 12000];
  let probeIndex = 0;
  let probeStatus = 'PENDING';

  const isTopFrame = (() => {
    try { return window.top === window; } catch (_) { return false; }
  })();

  // The composer alone decides this. Most of these tools only render a send
  // button once the box has text, so requiring it reports a failure that isn't
  // one — and Enter is gated independently of any button.
  function probe() {
    const composer = deepQueryFirstOf(ADAPTER.composer);
    if (composer) return setProbeStatus('OK', '');
    // Selectors all missed — protecting anyway if discovery is sure of the box.
    if (discoverComposer()) return setProbeStatus('DISCOVERED', '');
    if (VISUAL?.get()) return setProbeStatus('DISCOVERED', '');
    if (probeIndex >= PROBE_DELAYS_MS.length && VISUAL) {
      void VISUAL.locate().then(el => {
        if (el) setProbeStatus('DISCOVERED', '');
      });
    }
    return setProbeStatus('FAILED', 'composer not found');
  }

  function setProbeStatus(status, detail) {
    const changed = status !== probeStatus;
    probeStatus = status;
    updateBadge();

    if (status === 'OK' || status === 'DISCOVERED') warmEngine();
    if (status === 'OK') {
      if (changed) info(`gate active on ${ADAPTER.label} (${location.hostname})`);
      return true;
    }
    if (status === 'DISCOVERED') {
      if (changed) {
        info(`gate active on ${ADAPTER.label} (${location.hostname}) — message box found by discovery; ` +
          'the selectors in adapters.js no longer match this page');
      }
      return true;
    }
    if (probeIndex < PROBE_DELAYS_MS.length) return false;
    if (!isTopFrame) return false;      // iframes legitimately have no composer

    warn(
      `NOT PROTECTING ${ADAPTER.label} (${location.hostname}): ${detail}. ` +
      `The composer selectors in adapters.js do not match this page, and discovery found no clear message box.` +
      (ADAPTER.verified ? '' : ' NOTE: this adapter is marked unverified.')
    );
    return false;
  }

  // Start the local host while the user is still reading or typing. It loads its
  // models for seconds, and starting it on the first Enter made that prompt wait.
  const WARM_EVERY_MS = 20 * 1000;
  let policyLoaded = false;
  let lastWarm = 0;

  function warmEngine() {
    if (!policyLoaded || !POLICY.get().enabled || document.hidden) return;
    if (Date.now() - lastWarm < WARM_EVERY_MS) return;
    lastWarm = Date.now();
    try {
      chrome.runtime.sendMessage({ type: 'AI_DLP_WARM' }, () => void chrome.runtime.lastError);
    } catch (_) { /* the extension was reloaded under this page */ }
  }

  const composerFound = () => probeStatus === 'OK' || probeStatus === 'DISCOVERED';
  document.addEventListener('visibilitychange', () => { if (composerFound()) warmEngine(); });

  function scheduleProbe() {
    if (probe()) return;
    if (probeIndex >= PROBE_DELAYS_MS.length) return;
    setTimeout(scheduleProbe, PROBE_DELAYS_MS[probeIndex++]);
  }

  let lastHref = location.href;
  function watchForNavigation() {
    setInterval(() => {
      if (location.href === lastHref) return;
      lastHref = location.href;
      currentComposer = null;
      probeIndex = 0;
      probeStatus = 'PENDING';
      scheduleProbe();
    }, 3000);
  }

  // =======================================================================
  // Debug counter box
  // =======================================================================
  let badge = null;

  function ensureBadge() {
    if (!DEBUG || badge || !document.body) return;
    badge = document.createElement('div');
    Object.assign(badge.style, {
      position: 'fixed', bottom: '12px', right: '12px', zIndex: '2147483647',
      background: 'rgba(16,163,127,.95)', color: '#fff', font: '12px/1.5 monospace',
      padding: '8px 10px', borderRadius: '8px', pointerEvents: 'none', whiteSpace: 'pre'
    });
    document.body.appendChild(badge);
  }

  function updateBadge() {
    if (!DEBUG) return;
    ensureBadge();
    if (!badge) return;
    const buf = currentComposer && buffers.has(currentComposer) ? buffers.get(currentComposer) : '';
    badge.textContent =
      `AI-DLP gate — ${ADAPTER.label}\n` +
      `probe:${probeStatus}  ${gateInFlight ? 'SCANNING…' : 'idle'}\n` +
      `keystrokes:${keystrokes}  pastes:${pastes}\n` +
      `submits:${submits}  uploads:${uploads}\n` +
      `held:${heldSubmits}  blocked:${blockedSubmits}/${blockedUploads}\n` +
      `redacted:${redactions}  buffer:${buf.length}`;
  }

  if (DEBUG) document.addEventListener('DOMContentLoaded', ensureBadge);

  // =======================================================================
  // Start up — LAST, after every declaration above exists. The first probe
  // runs synchronously and touches badge state; kicking off any earlier hits
  // the temporal dead zone on `let badge`.
  // =======================================================================
  // Policy first: enforcement must never run against defaults when the user has
  // configured something else. Everything before this point only registers
  // listeners; nothing can reach a decision until a scan returns.
  // Clear cached scan verdicts whenever policies change so re-testing the same
  // prompt immediately applies the updated policy rules.
  if (typeof POLICY.onChange === 'function') {
    POLICY.onChange(() => {
      verdictCache.clear();
      inflightText = null;
    });
  }

  POLICY.load().then(() => {
    if (globalThis.AIDLP_PANEL) globalThis.AIDLP_PANEL.mount();
    policyLoaded = true;
    if (composerFound()) warmEngine();
    log(`policy loaded — protection ${POLICY.get().enabled ? 'ON' : 'OFF'}`);
  });

  scheduleProbe();
  watchForNavigation();

  log(`loaded on ${ADAPTER.label} — gating typing, paste, upload, submit`);
})();
