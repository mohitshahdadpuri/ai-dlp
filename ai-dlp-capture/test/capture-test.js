/**
 * Tests for the AI DLP gating extension.
 *
 * Runs the REAL adapters.js + content.js inside a minimal DOM shim, so these
 * assert the shipped code rather than a copy of its logic.
 *
 *   node test/capture-test.js
 *
 * The load-bearing assertions are the negative ones: that a prompt is NOT sent
 * while a scan is outstanding, and that a flagged file NEVER reaches the page.
 */
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const ROOT = path.join(__dirname, '..');
const ADAPTERS_SRC = fs.readFileSync(path.join(ROOT, 'adapters.js'), 'utf8');
const DISCOVERY_SRC = fs.readFileSync(path.join(ROOT, 'discovery.js'), 'utf8');
const CONTENT_SRC = fs.readFileSync(path.join(ROOT, 'content.js'), 'utf8');
const POLICY_SRC = fs.readFileSync(path.join(ROOT, 'policy.js'), 'utf8');

// The native setter writes regardless of what the component wants — except on
// a 'restores' editor, which puts its own text back no matter how you write it.
function makeNativeValueProto() {
  const proto = {};
  Object.defineProperty(proto, 'value', {
    configurable: true,
    get() { return this._text; },
    set(v) { if (this._quirk !== 'restores') this._text = v; },
  });
  return proto;
}

function makeEnv({
  hostname = 'chatgpt.com', composerTag = 'DIV', inShadow = false,
  noComposer = false, noSendButton = false, isSubframe = false,
  compressTime = false, debugOn = false,
  verdict = { ok: true, kind: 'text', danger: false },
  byKind = null, respondDelay = 0, initialText = '',
  // Editor behaviours seen in the wild:
  //   'restores'      — accepts every edit and puts its own text back; nothing works
  //   'controlled'    — ignores execCommand; only the native value setter works (React)
  //   'pasteOnly'     — model-backed editor (M365 Copilot's Fluent editor):
  //                     ignores execCommand and DOM writes, honours paste
  //   'richText'      — ProseMirror (claude.ai): one text node per line, and a
  //                     selection of a whole line or box is only noticed on
  //                     selectionchange; inserting before that adds to the text
  editorQuirk = null,
  // Seed chrome.storage with a policy before content.js reads it.
  policy = null,
  // Anything else to seed into chrome.storage.local — the scan engine and the
  // local host's advertised size cap, which content.js reads at load.
  storage = null,
  // Canned replies for the backend proxies in background.js.
  policiesResponse = null,
  historyResponse = null,
  // 'wrapperComposer' models M365 Copilot: the adapter's selector matches an
  // outer wrapper holding almost no text, while the real editor sits inside.
  wrapperComposer = false,
  // Install a stand-in for panel.js so state.panelStatus records what the
  // floating console is told. Off by default: with no panel, recordAction
  // falls through to POLICY.addHistory, which is what most tests assert on.
  withPanel = false,
  // false models a site that accepts nothing we dispatch — no chip appears on
  // any route. The gate must notice and say so.
  acceptsFiles = true,
} = {}) {
  const listeners = {};
  const state = {
    sent: [],              // payloads passed to sendMessage
    runtimeListeners: [],  // content.js's chrome.runtime.onMessage handlers
    prevented: 0,          // gate must cancel the page's event
    stopped: 0,
    sendClicks: 0,         // our replay clicking the page's send button
    replayed: [],          // events WE re-dispatch: {type, files}
    pageSawFiles: 0,       // FILES that reached the page = reached the tool
    pageEvents: [],
    warnings: [],
    createdElements: 0,
    ports: [],             // file-scan ports the content script opened
    streamed: [],          // {name, received} per completed file upload
    panelStatus: [],       // what the floating console was told, in order
    posted: [],          // history entries pushed to the backend
    warms: 0,            // requests to start the local host early
    storage: Object.assign({}, storage || {}, policy ? { aidlp_policy: policy } : {}),
  };

  // Backing store, so a "swallowing" editor can accept writes and ignore them.
  const composer = { tagName: composerTag, nodeType: 1, id: 'prompt-textarea', _text: initialText };
  const swallows = editorQuirk === 'restores' || editorQuirk === 'controlled' || editorQuirk === 'pasteOnly';

  const defineSwallowing = (prop) => Object.defineProperty(composer, prop, {
    configurable: true,
    get() { return this._text; },
    set(v) { if (!swallows) this._text = v; },
  });

  // The outer element an adapter selector matches in wrapper mode. Its text is
  // just the zero-width characters Copilot leaves lying around — nothing like
  // what is on screen.
  const wrapper = {
    tagName: 'DIV', nodeType: 1, _text: '​‌',
    getAttribute: () => null, matches: () => false, focus() {},
    closest: () => wrapper,
    dispatchEvent: () => true,
  };
  Object.defineProperty(wrapper, 'innerText', {
    configurable: true, get() { return this._text; }, set(v) { this._text = v; },
  });

  // What the page is SHOWING as attachments. The gate confirms a hand-back by
  // looking for the file name near the composer, so a page that accepts a file
  // has to render it — otherwise the gate is right to conclude nothing landed,
  // which is the bug this models.
  const attachmentArea = {
    tagName: 'DIV', nodeType: 1, _names: [], parentElement: null,
    getAttribute: () => null, matches: () => false, closest: () => null,
    get textContent() { return this._names.join(' '); },
  };
  composer.parentElement = attachmentArea;

  composer._quirk = editorQuirk;
  if (composerTag === 'TEXTAREA') defineSwallowing('value');
  else { defineSwallowing('innerText'); defineSwallowing('textContent'); }

  const rich = editorQuirk === 'richText' ? { range: null, synced: false } : null;
  if (rich) {
    const setLines = (t) => { composer._lines = t.split('\n').map((v) => ({ nodeType: 3, nodeValue: v })); };
    setLines(initialText.replace(/\n\n/g, '\n'));
    for (const prop of ['innerText', 'textContent', '_text']) {
      Object.defineProperty(composer, prop, {
        configurable: true,
        get() { return this._lines.map((n) => n.nodeValue).join('\n\n'); },
        set(v) { setLines(v); },
      });
    }
    rich.insert = (text) => {
      const r = rich.range;
      const wholeLine = r && r.node && r.a === 0 && r.b === r.node.nodeValue.length;
      if (r && r.node && (rich.synced || !wholeLine || !text)) r.node.nodeValue = r.node.nodeValue.slice(0, r.a) + text + r.node.nodeValue.slice(r.b);
      else if (rich.synced) setLines(text);
      else composer._lines[composer._lines.length - 1].nodeValue += text;
      rich.range = null; rich.synced = false;
    };
  }

  Object.assign(composer, {
    getAttribute: () => null,
    matches: () => false,
    focus() {},
    setSelectionRange(a, b) { composer._sel = [a, b]; },
    // EDITABLE_SEL (content.js) is the only selector starting with the
    // contenteditable pair; everything else asked for here is an adapter
    // selector. In wrapper mode the adapter resolves to the near-empty wrapper
    // while the editable resolves to this element, which is the real editor.
    closest: (sel) => {
      const isEditableProbe = sel.startsWith('[contenteditable="true"], ');
      if (wrapperComposer) return isEditableProbe ? composer : wrapper;
      return (sel === '#prompt-textarea' || sel.includes('contenteditable') || sel.includes('textarea')) ? composer : null;
    },
    dispatchEvent(ev) {
      if (ev.target === undefined) ev.target = composer;
      (listeners[ev.type] || []).forEach((fn) => fn(ev));
      return true;
    },
  });

  const sendButton = {
    tagName: 'BUTTON', nodeType: 1, disabled: false,
    getAttribute: (n) => (n === 'data-testid' ? 'send-button' : null),
    matches: (sel) => sel === '[data-testid="send-button"]',
    click() { state.sendClicks++; },
  };

  const fileInput = {
    tagName: 'INPUT', type: 'file', nodeType: 1, files: [], value: 'C:\\fake',
    getAttribute: () => null, matches: () => false, closest: () => null, focus() {},
    dispatchEvent(ev) {
      if (ev.target === undefined) ev.target = fileInput;
      // Only the replay reaches here — the user's own pick goes through fire().
      if (ev.type === 'change' && acceptsFiles) {
        for (const f of fileInput.files || []) attachmentArea._names.push(f.name);
      }
      (listeners[ev.type] || []).forEach((fn) => fn(ev));
      return true;
    },
  };

  const shadowRoot = {
    querySelector: (sel) => (sel === '#prompt-textarea' ? composer : null),
    querySelectorAll: () => [],
  };
  const shadowHost = { tagName: 'DIV', nodeType: 1, shadowRoot, getAttribute: () => null, matches: () => false };
  if (inShadow) { composer.getRootNode = () => shadowRoot; shadowRoot.host = shadowHost; shadowHost.getRootNode = () => document; }
  else composer.getRootNode = () => document;

  // A real body, because the gate reads the page's text to decide whether the
  // site took the file — and our own status pill is mounted in here too.
  const mkNode = () => {
    const node = {
      style: {}, id: '', _text: '', children: [], nodeType: 1,
      appendChild(c) { node.children.push(c); return c; },
      getAttribute: () => null,
    };
    Object.defineProperty(node, 'textContent', {
      configurable: true,
      get() { return node._text + node.children.map((c) => c.textContent || '').join(''); },
      set(v) { node._text = v; node.children.length = 0; },
    });
    return node;
  };
  const body = mkNode();

  const document = {
    body,
    head: { appendChild() {} },
    documentElement: { appendChild() {} },
    addEventListener(type, fn) { (listeners[type] = listeners[type] || []).push(fn); },
    getElementById: (id) => body.children.find((c) => c.id === id) || null,
    createElement: () => { state.createdElements++; return mkNode(); },
    dispatchEvent(ev) { if (rich && ev.type === 'selectionchange') rich.synced = true; return true; },
    createRange: () => ({
      setStart(node, a) { this.node = node; this.a = a; }, setEnd(_n, b) { this.b = b; },
      selectNodeContents() {}, deleteContents() {},
    }),
    createTreeWalker: () => {
      const nodes = rich ? composer._lines.slice() : [];
      return { nextNode: () => nodes.shift() || null };
    },
    execCommand(cmd, _s, text) {
      if (rich) {
        if (cmd === 'delete' || cmd === 'insertText') rich.insert(cmd === 'delete' ? '' : text || '');
        return true;
      }
      const read = () => composer.tagName === 'TEXTAREA' ? composer.value : composer.innerText;
      const write = (v) => { if (composer.tagName === 'TEXTAREA') composer.value = v; else composer.innerText = v; };

      // These editors report success and change nothing.
      if (swallows) return true;

      if (cmd === 'delete' && composer._sel) {
        const [a, b] = composer._sel;
        write(read().slice(0, a) + read().slice(b));
        return true;
      }
      if (cmd === 'insertText') { write(text || ''); return true; }
      return true;
    },
    querySelector(sel) {
      const isSend = /send-button|Send|Submit|submit/.test(sel);
      if (isSend) return noSendButton ? null : sendButton;
      if (inShadow || noComposer) return null;
      if (sel === '#prompt-textarea' || sel.includes('contenteditable') || sel.includes('textarea')) return composer;
      return null;
    },
    querySelectorAll(sel) {
      if (sel === '*') return inShadow ? [shadowHost] : [];
      const isSend = /send-button|Send|Submit|submit/.test(sel);
      if (isSend && !noSendButton) return [sendButton];
      return [];
    },
  };

  const mkEvent = (type, o, filesFrom) => {
    const files = filesFrom ? (filesFrom.files || []) : [];
    state.replayed.push({ type, files: files.length });
    // A real site renders what it accepts, and the gate now confirms a
    // hand-back by looking for that. Without this the fake page swallows every
    // route silently and the gate is right to report the upload lost.
    if (acceptsFiles) for (const f of files) attachmentArea._names.push(f.name);
    return Object.assign({ type }, o);
  };

  const sandbox = {
    console: { log() {}, error() {}, warn(...a) { state.warnings.push(a.join(' ')); } },
    document,
    location: { hostname, pathname: '/c/1', href: `https://${hostname}/c/1` },
    navigator: {},
    NodeFilter: { SHOW_TEXT: 4 },
    // The local engine hands back a sanitized copy as base64; content.js
    // rebuilds it into a File before replaying the upload. `text` is what the
    // assertions read back — enough to prove the PAGE got the cleaned bytes
    // and not the original.
    atob: (b64) => Buffer.from(String(b64), 'base64').toString('binary'),
    // The gate slices files with File.slice and reads each slice; the shim
    // Files below carry their bytes as a string, so a slice is a substring.
    FileReader: class {
      readAsDataURL(blob) {
        const text = (blob && blob.text) || '';
        this.result = `data:application/octet-stream;base64,${Buffer.from(text, 'binary').toString('base64')}`;
        setTimeout(() => this.onload && this.onload(), 1);
      }
    },
    File: class {
      constructor(parts, name, opts = {}) {
        const bytes = parts[0] || [];
        this.name = name;
        this.type = opts.type || '';
        this.lastModified = opts.lastModified || 0;
        this.size = bytes.length || 0;
        this.text = String.fromCharCode(...bytes);
      }
    },
    Event: class { constructor(type, o = {}) { Object.assign(this, mkEvent(type, o)); } },
    KeyboardEvent: class { constructor(type, o = {}) { Object.assign(this, mkEvent(type, o)); } },
    DragEvent: class { constructor(type, o = {}) { Object.assign(this, mkEvent(type, o, o.dataTransfer)); } },
    ClipboardEvent: class { constructor(type, o = {}) { Object.assign(this, mkEvent(type, o, o.clipboardData)); } },
    DataTransfer: class {
      constructor() { this._f = []; this._d = {}; this.items = { add: (f) => this._f.push(f) }; }
      get files() { return this._f; }
      setData(type, val) { this._d[type] = val; }
      getData(type) { return this._d[type] || ''; }
    },
    Promise, Set, Map, WeakMap, JSON, Math, String, Number, Array, Object,
    Boolean, RegExp, Error, Date, Uint8Array, Infinity,
    // A 'controlled' field swallows el.value = x (React tracks what it set),
    // but the prototype's native setter still writes. content.js relies on
    // exactly that to defeat controlled components.
    HTMLTextAreaElement: { prototype: makeNativeValueProto() },
    HTMLInputElement: { prototype: makeNativeValueProto() },
    setTimeout: compressTime ? (fn, ms, ...a) => setTimeout(fn, Math.min(ms || 0, 20), ...a) : setTimeout,
    clearTimeout,
    setInterval: compressTime ? (fn, ms, ...a) => setInterval(fn, Math.max(ms || 0, 5000), ...a) : setInterval,
    clearInterval,
    chrome: {
      // In-memory chrome.storage.local, enough for the policy engine and
      // history. Callback style, like the real API.
      storage: {
        local: {
          get(keys, cb) {
            const out = {};
            for (const k of [].concat(keys)) if (k in state.storage) out[k] = state.storage[k];
            setTimeout(() => cb(out), 0);
          },
          set(obj, cb) {
            Object.assign(state.storage, obj);
            setTimeout(() => cb && cb(), 0);
          },
        },
        onChanged: { addListener() {} },
      },
      runtime: {
        lastError: null,
        onMessage: { addListener(fn) { state.runtimeListeners.push(fn); } },
        sendMessage(msg, cb) {
          // Backend proxies: policies, history read, history write.
          if (msg && msg.type === 'AI_DLP_POLICIES') {
            if (cb) setTimeout(() => cb(policiesResponse), 0);
            return;
          }
          if (msg && msg.type === 'AI_DLP_HISTORY_GET') {
            if (cb) setTimeout(() => cb(historyResponse), 0);
            return;
          }
          if (msg && msg.type === 'AI_DLP_HISTORY_ADD') {
            state.posted.push(msg.entry);
            return;
          }
          if (msg && msg.type === 'AI_DLP_HISTORY_CLEAR') return;
          if (msg && msg.type === 'AI_DLP_WARM') { state.warms++; return; }

          state.sent.push(msg && msg.payload);
          if (!cb) return;
          const kind = msg && msg.payload && msg.payload.kind;
          const rule = byKind && byKind[kind] ? byKind[kind] : { verdict, delay: respondDelay };
          // Either may be a function of the payload, so a reply can depend on
          // the text (an LLM-like delay, a verdict for one draft and not another).
          const delay = typeof rule.delay === 'function' ? rule.delay(msg.payload) : rule.delay;
          const reply = typeof rule.verdict === 'function' ? rule.verdict(msg.payload) : rule.verdict;
          if (delay === Infinity) return;           // never answers
          setTimeout(() => cb(reply), delay || 0);
        },

        // Files stream to the worker over a port rather than in one message.
        // This stands in for background.js's end: collect the slices, check
        // they add up, then answer with the canned file verdict — including
        // the cleaned copy in its own messages, the way the worker sends it.
        connect({ name }) {
          const listeners = [];
          const disconnects = [];
          let meta = null;
          let received = 0;
          let gone = false;

          const deliver = (m) => setTimeout(() => { if (!gone) listeners.forEach((fn) => fn(m)); }, 0);

          const port = {
            name,
            onMessage: { addListener(fn) { listeners.push(fn); } },
            onDisconnect: { addListener(fn) { disconnects.push(fn); } },
            disconnect() { gone = true; },
            postMessage(m) {
              if (gone || !m) return;
              if (m.type === 'begin') { meta = m.file || {}; state.sent.push({ kind: 'file', file: meta, tool: m.tool }); return; }
              if (m.type === 'chunk') { received += Buffer.from(m.data, 'base64').length; return; }
              if (m.type !== 'end') return;

              state.streamed.push({ name: meta && meta.name, received });
              const rule = (byKind && byKind.file) || { verdict, delay: respondDelay };
              if (rule.delay === Infinity) return;  // never answers

              setTimeout(() => {
                if (gone) return;
                const v = rule.verdict;
                const clean = v && v.sanitized;
                if (!clean || !clean.bytesBase64) return deliver({ type: 'verdict', verdict: v, hasClean: false });

                // The worker strips the bytes off the verdict and sends them
                // separately; mirror that or the test would not exercise the
                // reassembly at all.
                const head = Object.assign({}, v, {
                  sanitized: { name: clean.name, mimeType: clean.mimeType, size: clean.size },
                });
                deliver({ type: 'verdict', verdict: head, hasClean: true });
                deliver({ type: 'clean', data: clean.bytesBase64 });
                deliver({ type: 'done' });
              }, rule.delay || 0);
            },
          };
          state.ports.push(port);
          return port;
        },
      },
      tabs: { sendMessage() {} },
    },
  };

  const win = {addEventListener: (type, fn) => document.addEventListener(type, fn)};
  win.top = isSubframe ? { other: true } : win;
  win.getSelection = () => ({ removeAllRanges() {}, addRange(r) { if (rich) { rich.range = r; rich.synced = false; } } });
  sandbox.window = win;
  sandbox.globalThis = sandbox;
  sandbox.self = sandbox;

  vm.createContext(sandbox);
  vm.runInContext(fs.readFileSync(path.join(ROOT, 'image-guard.js'), 'utf8'), sandbox);
  vm.runInContext(POLICY_SRC, sandbox, { filename: 'policy.js' });
  vm.runInContext(ADAPTERS_SRC, sandbox, { filename: 'adapters.js' });
  vm.runInContext(DISCOVERY_SRC, sandbox, { filename: 'discovery.js' });

  // A stand-in for panel.js. Only `status` is interesting here — the real panel
  // leaves its spinner running until someone tells it the scan ended, so a gate
  // that never reports a final status hangs the console. `record` forwards to
  // the policy engine, which is where it lands without a panel mounted.
  if (withPanel) {
    sandbox.AIDLP_PANEL = {
      mount() {},
      status(text, tone) { state.panelStatus.push({ text, tone: tone || 'busy' }); },
      record(entry) { return sandbox.AIDLP_POLICY.addHistory(entry); },
    };
  }

  const src = debugOn ? CONTENT_SRC.replace('const DEBUG = false', 'const DEBUG = true') : CONTENT_SRC;
  vm.runInContext(src, sandbox, { filename: 'content.js' });

  // A model-backed editor: ignores execCommand and DOM writes, but applies a
  // paste through its own handler. Registered after content.js so it sits
  // downstream, like the real page's editor does.
  if (editorQuirk === 'pasteOnly') {
    (listeners.paste = listeners.paste || []).push((ev) => {
      const text = ev.clipboardData && ev.clipboardData.getData && ev.clipboardData.getData('text/plain');
      if (typeof text === 'string') composer._text = text;   // its own model wins
    });
  }

  const fire = (type, extra = {}) => {
    let stopped = false;
    const ev = {
      type, target: composer, key: undefined, shiftKey: false, isComposing: false,
      composedPath: () => [composer],
      preventDefault() { state.prevented++; },
      stopPropagation() { state.stopped++; },
      stopImmediatePropagation() { state.stopped++; stopped = true; },
      ...extra,
    };
    for (const fn of (listeners[type] || [])) { if (stopped) break; fn(ev); }
    return ev;
  };

  const addPageListener = (type) => {
    (listeners[type] = listeners[type] || []).push((ev) => {
      const files = (ev.dataTransfer && ev.dataTransfer.files) ||
        (ev.clipboardData && ev.clipboardData.files) ||
        (ev.target && ev.target.files) || [];
      state.pageEvents.push(`${type}:${files.length}`);
      state.pageSawFiles += files.length;
      for (const f of files) attachmentArea._names.push(f.name);
    });
  };

  const setText = (t) => { composer._text = t; };   // bypasses the swallow
  const getText = () => composer._text;

  return { state, composer, sendButton, fileInput, fire, setText, getText,
           addPageListener, listeners, sandbox };
}

const wait = (ms) => new Promise((r) => setTimeout(r, ms));

// A stand-in for a picked File. The gate reads a file in slices now, so these
// need real bytes and a working slice() — `text` is what the FileReader shim
// encodes, and what the port shim counts to check the whole file arrived.
function mkFile(name, { type = '', lastModified = 1, text = null, size = null } = {}) {
  const body = text !== null ? text : 'X'.repeat(size === null ? 8 : size);
  return {
    name, type, lastModified,
    size: size === null ? body.length : size,
    text: body,
    slice(start, end) {
      const part = body.slice(start, end);
      return { text: part, size: part.length, type, arrayBuffer:async () => Uint8Array.from(Buffer.from(part, 'binary')).buffer };
    },
  };
}
let failures = 0;
const shipWarnings = [];
function check(name, cond, detail = '') {
  console.log(`${cond ? 'PASS' : 'FAIL'}  ${name}${detail ? ' — ' + detail : ''}`);
  if (!cond) failures++;
}
const textScans = (s) => s.sent.filter((p) => p && p.kind === 'text');
const fileScans = (s) => s.sent.filter((p) => p && p.kind === 'file');

(async () => {
  // ===== capture =========================================================
  {
    const env = makeEnv();
    env.setText('hello');
    env.fire('input');
    check('typing is captured into the buffer', env.listeners.input.length > 0);
    check('typing does not scan immediately', textScans(env.state).length === 0);
    await wait(1200);
    check('typing scans after the idle delay', textScans(env.state).length === 1,
      `scans=${textScans(env.state).length}`);
  }

  // ===== submit gate =====================================================
  {
    const env = makeEnv({ initialText: 'a clean prompt' });
    env.fire('keydown', { key: 'Enter' });
    check('gate: page never sees the Enter', env.state.prevented === 1 && env.state.stopped > 0);
    check('gate: not sent synchronously', env.state.sendClicks === 0);
    await wait(150);
    check('gate: replayed once after a clean verdict', env.state.sendClicks === 1,
      `clicks=${env.state.sendClicks}`);
  }

  {
    const env = makeEnv({
      initialText: 'my PAN is ABCPD1234E ok',
      verdict: { ok: true, kind: 'text', danger: true, removedValues: ['ABCPD1234E'], matchedPatterns: ['PAN'] },
    });
    env.fire('keydown', { key: 'Enter' });
    await wait(400);
    check('gate: sensitive prompt is NOT sent', env.state.sendClicks === 0, `clicks=${env.state.sendClicks}`);
    check('gate: the span is stripped', !env.getText().includes('ABCPD1234E'), JSON.stringify(env.getText()));
    check('gate: surrounding text kept', env.getText().includes('my PAN is') && env.getText().includes('ok'),
      JSON.stringify(env.getText()));
  }

  {
    const env = makeEnv({ initialText: 'server is down', respondDelay: Infinity, compressTime: true });
    env.fire('keydown', { key: 'Enter' });
    check('gate: held immediately', env.state.prevented === 1);
    check('gate: not sent before the deadline', env.state.sendClicks === 0);
    await wait(400);
    check('gate: held after timeout (failOpen defaults to false)', env.state.sendClicks === 0, `clicks=${env.state.sendClicks}`);
  }

  {
    // An admin who chose failOpen still gets the old behaviour.
    const env = makeEnv({ initialText: 'server is down', respondDelay: Infinity, compressTime: true,
      policy: { failOpen: true } });
    await wait(30);
    env.fire('keydown', { key: 'Enter' });
    await wait(400);
    check('gate: released after timeout when failOpen is on', env.state.sendClicks === 1, `clicks=${env.state.sendClicks}`);
  }

  {
    const env = makeEnv({ initialText: 'clicked send' });
    env.fire('pointerdown', { composedPath: () => [env.sendButton] });
    env.fire('mousedown', { composedPath: () => [env.sendButton] });
    env.fire('click', { composedPath: () => [env.sendButton] });
    check('gate: all three button events blocked', env.state.prevented === 3, `prevented=${env.state.prevented}`);
    await wait(150);
    check('gate: one press = one replay', env.state.sendClicks === 1, `clicks=${env.state.sendClicks}`);
    check('gate: one press = one scan', textScans(env.state).length === 1, `scans=${textScans(env.state).length}`);
  }

  // A real press spreads its three events over ~100 ms, and the local engine
  // answers well inside that. The press's click used to arrive after the gate
  // had finished, open a second gate on the cleaned text and send it, so a
  // mouse click skipped the review press that Enter requires (browser run
  // PRM-12b).
  const panVerdict = (p) => (String(p && p.text).includes('ABCPD1234E')
    ? { ok: true, kind: 'text', danger: true, removedValues: ['ABCPD1234E'], matchedPatterns: ['PAN'] }
    : { ok: true, kind: 'text', danger: false });
  {
    const env = makeEnv({ initialText: 'my PAN is ABCPD1234E ok', verdict: panVerdict });
    const at = { composedPath: () => [env.sendButton] };
    env.fire('pointerdown', at);
    await wait(150);                                   // the gate has finished
    env.fire('mousedown', at);
    env.fire('click', at);
    await wait(250);
    check('gate: a late click of the same press does not send the cleaned prompt',
      env.state.sendClicks === 0, `clicks=${env.state.sendClicks}`);
    check('gate: the late events of the press are still cancelled', env.state.prevented === 3,
      `prevented=${env.state.prevented}`);
    check('gate: the late click does not start a second scan', textScans(env.state).length === 1,
      `scans=${textScans(env.state).length}`);    check('gate: the PAN was removed by the one gate', !env.getText().includes('ABCPD1234E'),
      JSON.stringify(env.getText()));

    // The user reviews, then presses Send again: a new press, a new gate.
    env.fire('pointerdown', at);
    env.fire('mousedown', at);
    env.fire('click', at);
    await wait(250);
    check('gate: the next press sends the cleaned prompt', env.state.sendClicks === 1,
      `clicks=${env.state.sendClicks}`);
  }

  {
    const env = makeEnv({ initialText: 'a clean prompt' });
    const at = { composedPath: () => [env.sendButton] };
    env.fire('pointerdown', at);
    await wait(150);                                   // released and replayed already
    env.fire('click', at);
    await wait(150);
    check('gate: a clean press is sent once, not again by its own late click',
      env.state.sendClicks === 1 && textScans(env.state).length === 1,
      `clicks=${env.state.sendClicks} scans=${textScans(env.state).length}`);
  }

  {
    // Tab to the button and press Space: a click with no pointerdown before it.
    const env = makeEnv({ initialText: 'my PAN is ABCPD1234E ok', verdict: panVerdict });
    env.fire('click', { composedPath: () => [env.sendButton] });
    await wait(250);
    check('gate: a keyboard-activated click is still gated', env.state.prevented === 1
      && textScans(env.state).length === 1 && env.state.sendClicks === 0,
      `prevented=${env.state.prevented} scans=${textScans(env.state).length} clicks=${env.state.sendClicks}`);
  }

  {
    // A press that never clicked (pointer dragged off the button) must not
    // swallow a click that comes much later.
    const env = makeEnv({ initialText: 'a clean prompt' });
    const at = { composedPath: () => [env.sendButton] };
    env.fire('pointerdown', at);
    await wait(1700);                                  // past the press window
    env.setText('a second clean prompt');
    env.fire('click', at);
    await wait(150);
    check('gate: a stale press does not swallow a later click', textScans(env.state).length === 2,
      `scans=${textScans(env.state).length}`);
  }

  {
    const env = makeEnv({ initialText: '' });
    await wait(50);
    check('warm-up: opening a chat page starts the local host once', env.state.warms === 1, `warms=${env.state.warms}`);
    check('warm-up: nothing is scanned for it', env.state.sent.length === 0);
    const off = makeEnv({ initialText: '', policy: { enabled: false } });
    await wait(50);
    check('warm-up: not while protection is off', off.state.warms === 0, `warms=${off.state.warms}`);
    const none = makeEnv({ initialText: '', noComposer: true });
    await wait(50);
    check('warm-up: not on a page without a message box', none.state.warms === 0, `warms=${none.state.warms}`);
  }

  {
    const env = makeEnv({ initialText: 'impatient', respondDelay: 60 });
    env.fire('keydown', { key: 'Enter' });
    env.fire('keydown', { key: 'Enter' });
    env.fire('keydown', { key: 'Enter' });
    check('gate: every Enter blocked', env.state.prevented === 3);
    await wait(250);
    check('gate: mashing Enter yields one send', env.state.sendClicks === 1, `clicks=${env.state.sendClicks}`);
  }

  {
    const env = makeEnv({ initialText: 'line one' });
    env.fire('keydown', { key: 'Enter', shiftKey: true });
    check('gate: Shift+Enter is not intercepted', env.state.prevented === 0 && env.state.sendClicks === 0);
  }

  // The rolling typing scan should make submit instant instead of rescanning.
  {
    const env = makeEnv({ initialText: '' });
    env.setText('scan me while typing');
    env.fire('input');
    await wait(1200);
    check('rolling scan: one scan from typing', textScans(env.state).length === 1);

    env.fire('keydown', { key: 'Enter' });
    await wait(150);
    check('rolling scan: submit reuses the verdict (no second scan)',
      textScans(env.state).length === 1, `scans=${textScans(env.state).length}`);
    check('rolling scan: still sent', env.state.sendClicks === 1);
  }

  // ===== send gate with an on-device model (LLM-like latency) ============
  // The local host's model answers in ~0.5-2.5 s, not milliseconds.

  // Held until a slow verdict arrives, and says it is checking on the device.
  {
    const env = makeEnv({ initialText: 'Send Ravi Kumar the file', respondDelay: 800, withPanel: true });
    env.fire('keydown', { key: 'Enter' });
    await wait(400);
    check('llm gate: held while the on-device model works', env.state.sendClicks === 0,
      `clicks=${env.state.sendClicks}`);
    const busy = env.state.panelStatus.find((s) => s.tone === 'busy');
    check('llm gate: status says "Checking on device…"', !!busy && busy.text === 'Checking on device…',
      JSON.stringify(env.state.panelStatus));
    await wait(700);
    check('llm gate: sent once the verdict arrives', env.state.sendClicks === 1,
      `clicks=${env.state.sendClicks}`);
  }

  // Past 1.5 s the status says it is still working rather than looking stuck.
  {
    const env = makeEnv({ initialText: 'slow model', respondDelay: 2000, withPanel: true });
    env.fire('keydown', { key: 'Enter' });
    await wait(1700);
    check('llm gate: "Still checking on device…" after 1.5 s',
      env.state.panelStatus.some((s) => s.text === 'Still checking on device…'),
      JSON.stringify(env.state.panelStatus.map((s) => s.text)));
    await wait(500);
    check('llm gate: slow verdict still sends', env.state.sendClicks === 1, `clicks=${env.state.sendClicks}`);
  }

  // Enter while the typing scan of the SAME text is still running: wait for
  // it, do not queue a second request behind it in the host.
  {
    const env = makeEnv({ initialText: '', respondDelay: 600 });
    env.setText('scan me with the model');
    env.fire('input');
    await wait(1100);                       // the idle scan has started, not finished
    check('llm reuse: idle scan in flight', textScans(env.state).length === 1);
    env.fire('keydown', { key: 'Enter' });
    await wait(300);
    check('llm reuse: not sent before that scan finishes', env.state.sendClicks === 0);
    await wait(400);
    check('llm reuse: one scan in total, no duplicate at send', textScans(env.state).length === 1,
      `scans=${textScans(env.state).length}`);
    check('llm reuse: sent on that scan\'s verdict', env.state.sendClicks === 1,
      `clicks=${env.state.sendClicks}`);
  }

  // A verdict for a draft the user has since edited must not decide the send.
  {
    const aadhaar = 'my Aadhaar is 2345 6789 0123';
    const env = makeEnv({
      initialText: '',
      respondDelay: 500,
      verdict: (p) => (p.text === aadhaar
        ? { ok: true, kind: 'text', danger: true, removedValues: ['2345 6789 0123'],
            matches: [{ pattern: 'Aadhar', value: '2345 6789 0123', action: 'block', source: 'regex' }] }
        : { ok: true, kind: 'text', danger: false }),
    });
    env.setText(aadhaar);
    env.fire('input');
    await wait(1100);                       // scan of the Aadhaar draft in flight
    env.setText('what is a good name for a cat');
    env.fire('keydown', { key: 'Enter' });
    await wait(1300);
    check('llm stale: a deleted value does not block the new prompt', env.state.sendClicks === 1,
      `clicks=${env.state.sendClicks}`);
    check('llm stale: the prompt sent is the new one, untouched',
      env.getText() === 'what is a good name for a cat', JSON.stringify(env.getText()));
  }

  // Typing on while a scan runs: no queue of stale drafts, one rescan of the
  // latest text once the running scan finishes.
  {
    // Timeline (scan takes 1.5 s): A starts at 1.0 s and ends at 2.5 s; the
    // typing pauses at 2.1 s and 3.2 s both land while a scan is running.
    const env = makeEnv({ initialText: '', respondDelay: 1500 });
    const scanned = () => textScans(env.state).map((p) => p.text);
    env.setText('first draft');
    env.fire('input');
    await wait(1100);                       // t=1.1 s: A running
    env.setText('first draft, now longer');
    env.fire('input');
    await wait(1100);                       // t=2.2 s: pause at 2.1 s fell inside A
    check('llm coalesce: no new scan while one is running', scanned().length === 1,
      JSON.stringify(scanned()));
    env.setText('first draft, now longer still');
    env.fire('input');
    await wait(1100);                       // t=3.3 s: A ended at 2.5 s -> one rescan
    check('llm coalesce: one rescan of where the text is NOW, skipping the draft between',
      JSON.stringify(scanned()) === JSON.stringify(['first draft', 'first draft, now longer still']),
      JSON.stringify(scanned()));
    await wait(1400);                       // t=4.7 s: the pause at 3.2 s matched the running scan
    check('llm coalesce: a pause on text already being scanned adds nothing', scanned().length === 2,
      JSON.stringify(scanned()));
  }

  // ===== upload gate =====================================================
  {
    const env = makeEnv({ byKind: { file: { verdict: { ok: true, kind: 'file', danger: false, name: 'ok.pdf' }, delay: 40 } } });
    env.addPageListener('change');
    env.fileInput.files = [mkFile('ok.pdf', { size: 10, type: 'application/pdf' })];
    env.fire('change', { target: env.fileInput, composedPath: () => [env.fileInput] });
    check('upload: page cut off from the original change', env.state.pageSawFiles === 0);
    check('upload: input emptied while held', env.fileInput.value === '');
    await wait(300);
    check('upload: clean file handed over', env.state.pageSawFiles === 1, `pageSaw=${env.state.pageSawFiles}`);
  }

  {
    const env = makeEnv({ byKind: { file: { verdict: { ok: true, kind: 'file', danger: true, name: 'bad.exe' }, delay: 40 } } });
    env.addPageListener('change');
    env.fileInput.files = [mkFile('bad.exe', { size: 999, lastModified: 2 })];
    env.fire('change', { target: env.fileInput, composedPath: () => [env.fileInput] });
    await wait(300);
    check('upload: flagged file NEVER reaches the page', env.state.pageSawFiles === 0,
      `pageSaw=${env.state.pageSawFiles}`);
    check('upload: no replay issued', !env.state.replayed.some((r) => r.type === 'change'),
      env.state.replayed.map((r) => r.type).join(','));
  }

  {
    const env = makeEnv({ byKind: { file: { verdict: { ok: true, kind: 'file', danger: true, name: 'bad.exe' }, delay: 40 } } });
    env.addPageListener('drop');
    env.fire('drop', { dataTransfer: { files: [mkFile('bad.exe', { size: 9, lastModified: 3 })] } });
    check('drop: cancelled, no files reached the page', env.state.prevented === 1 && env.state.pageSawFiles === 0,
      `pageEvents=${env.state.pageEvents.join(',')}`);
    check('drop: drag overlay dismissed with an EMPTY drop',
      env.state.replayed.some((r) => r.type === 'drop' && r.files === 0) &&
      env.state.replayed.some((r) => r.type === 'dragleave'),
      env.state.replayed.map((r) => `${r.type}:${r.files}`).join(','));
    await wait(300);
    check('drop: flagged file never replayed',
      !env.state.replayed.some((r) => r.type === 'drop' && r.files > 0));
  }

  {
    const env = makeEnv({ byKind: { file: { verdict: { ok: true, kind: 'file', danger: false, name: 'ok.png', imageProtection:true, scanComplete:true, sanitized:{name:'ok-sanitized.png',mimeType:'image/png',size:5,bytesBase64:'Q0xFQU4='} }, delay: 40 } } });
    env.fire('drop', { dataTransfer: { files: [mkFile('ok.png', { size: 9, type: 'image/png', lastModified: 4 })] } });
    await wait(300);
    check('drop: clean file replayed WITH the file',
      env.state.replayed.some((r) => r.type === 'drop' && r.files === 1),
      env.state.replayed.map((r) => `${r.type}:${r.files}`).join(','));
  }

  {
    const env = makeEnv({ byKind: { file: { verdict: { ok: true, kind: 'file', danger: false, name: 'shot.png' }, delay: 40 } } });
    const img = mkFile('shot.png', { size: 5, type: 'image/png', lastModified: 5 });
    env.fire('paste', { clipboardData: { items: [{ kind: 'file', getAsFile: () => img }], files: [] } });
    check('paste image: held (preventDefault)', env.state.prevented === 1);
    await wait(300);
    check('paste image: generic clean verdict without OCR is blocked',
      !env.state.replayed.some((r) => r.type === 'paste' && r.files === 1));
  }

  for (const engine of ['api', 'native']) {
    for (const verdict of [{ok:false,error:'OCR unavailable'}, {ok:true,danger:false}]) {
      const env = makeEnv({storage:{aidlp_scan_engine:engine}, policy:{files:{onUnscannable:'allow'}}, byKind:{file:{verdict,delay:20}}});
      env.addPageListener('change');
      env.fileInput.files = [mkFile('shot.jpg',{type:'image/jpeg'}),mkFile('notes.txt')];
      env.fire('change',{target:env.fileInput,composedPath:()=>[env.fileInput]});
      await wait(300);
      check(`image ${engine}: incomplete scan blocks whole mixed batch despite allow setting`,env.state.pageSawFiles===0);
    }
    const verdict = {ok:true,kind:'file',name:'shot.jpg',category:'Sensitive file',danger:true,redactions:1,imageProtection:true,scanComplete:true,sanitized:{name:'shot-sanitized.png',mimeType:'image/png',size:5,bytesBase64:'Q0xFQU4='}};
    const env = makeEnv({storage:{aidlp_scan_engine:engine},policy:{files:{onSensitive:'warn'}},byKind:{file:{verdict,delay:20}}});
    env.addPageListener('change');
    env.fileInput.files = [mkFile('shot.jpg',{type:'image/jpeg',text:'SECRET'})];
    env.fire('change',{target:env.fileInput,composedPath:()=>[env.fileInput]});
    await wait(300);
    check(`image ${engine}: only re-encoded copy reaches page`,env.state.pageSawFiles===1 && env.fileInput.files[0].name==='shot-sanitized.png' && env.fileInput.files[0].text==='CLEAN');
  }
  // ===== upload gate: the local (native) engine ==========================
  //
  // The local host does not answer "infected?" — it answers with a REDACTED
  // COPY. So the load-bearing assertions here are about WHICH bytes reached the
  // page: the cleaned ones, never the original, on every path that lets the
  // upload through.
  {
    const b64 = (s) => Buffer.from(s, 'binary').toString('base64');
    const sensitive = (name, extra = {}) => ({
      ok: true, kind: 'file', engine: 'native', danger: true,
      category: 'Sensitive file', name, redactions: 2, note: '', mode: 'mask',
      sanitized: { name, mimeType: 'text/plain', size: 7, bytesBase64: b64('CLEANED') },
      ...extra,
    });
    const pick = (env, name) => {
      env.fileInput.files = [mkFile(name, { text: 'PAN ABCDE1234F', type: 'text/plain', lastModified: 7 })];
      env.fire('change', { target: env.fileInput, composedPath: () => [env.fileInput] });
    };

    {
      const env = makeEnv({ byKind: { file: { verdict: sensitive('hr.txt'), delay: 20 } } });
      env.addPageListener('change');
      pick(env, 'hr.txt');
      await wait(300);
      check('native: the upload is released once sanitized', env.state.pageSawFiles === 1,
        `pageSaw=${env.state.pageSawFiles}`);
      check('native: the PAGE gets the cleaned bytes, not the original',
        env.fileInput.files[0] && env.fileInput.files[0].text === 'CLEANED',
        JSON.stringify(env.fileInput.files[0] && env.fileInput.files[0].text));
      check('native: the cleaned copy keeps the original name',
        env.fileInput.files[0] && env.fileInput.files[0].name === 'hr.txt');
    }

    {
      const env = makeEnv({
        policy: { files: { onSensitive: 'block' } },
        byKind: { file: { verdict: sensitive('hr.txt'), delay: 20 } },
      });
      env.addPageListener('change');
      pick(env, 'hr.txt');
      await wait(300);
      check('native: onSensitive=block keeps the file out of the page',
        env.state.pageSawFiles === 0, `pageSaw=${env.state.pageSawFiles}`);
    }

    {
      const env = makeEnv({
        policy: { files: { onSensitive: 'warn' } },
        byKind: { file: { verdict: sensitive('hr.txt'), delay: 20 } },
      });
      env.addPageListener('change');
      pick(env, 'hr.txt');
      await wait(300);
      check('native: onSensitive=warn uploads the ORIGINAL', env.state.pageSawFiles === 1 &&
        env.fileInput.files[0] && env.fileInput.files[0].text === 'PAN ABCDE1234F',
        `pageSaw=${env.state.pageSawFiles} text=${env.fileInput.files[0] && env.fileInput.files[0].text}`);
    }

    // The one that must fail closed: the host claims it redacted something but
    // sends nothing back. Releasing the original here would be the leak.
    {
      const env = makeEnv({
        byKind: { file: { verdict: sensitive('hr.txt', { sanitized: null }), delay: 20 } },
      });
      env.addPageListener('change');
      pick(env, 'hr.txt');
      await wait(300);
      check('native: a missing cleaned copy blocks instead of releasing the original',
        env.state.pageSawFiles === 0, `pageSaw=${env.state.pageSawFiles}`);
    }

    // A format the host refuses comes back as a failed scan, so the
    // onUnscannable policy decides — not a silent "clean".
    {
      const env = makeEnv({
        policy: { files: { onUnscannable: 'block' } },
        byKind: {
          file: {
            verdict: { ok: false, kind: 'file', engine: 'native', name: 'scan.pdf',
                       unscanned: true, error: 'unscanned (no text layer)' },
            delay: 20,
          },
        },
      });
      env.addPageListener('change');
      pick(env, 'scan.pdf');
      await wait(300);
      check('native: a refused format is unscannable, not clean',
        env.state.pageSawFiles === 0, `pageSaw=${env.state.pageSawFiles}`);
    }

    // The server's 10 MB cap has nothing to do with what the local host will
    // take — it advertises 500 MB and writes straight to a temp file. Applying
    // one engine's limit to the other is what turned an ordinary document into
    // "unscanned (too-large)" from a host that would have taken it happily.
    {
      const big = () => mkFile('big.pdf', { size: 12 * 1024 * 1024, type: 'application/pdf' });

      const onApi = makeEnv({ byKind: { file: { verdict: sensitive('big.pdf'), delay: 20 } } });
      onApi.addPageListener('change');          // the page accepts what is released
      onApi.fileInput.files = [mkFile('big.pdf', {size:1001*1024*1024,text:'x'})];
      onApi.fire('change', { target: onApi.fileInput, composedPath: () => [onApi.fileInput] });
      await wait(300);
      check('cap: a file above the server limit is rejected',
        !onApi.state.streamed.length &&
        (onApi.state.posted.find((e) => e && e.event === 'upload') || {}).detail
          .includes('too large for the DLP server'),
        (onApi.state.posted.find((e) => e && e.event === 'upload') || {}).detail);

      const onNative = makeEnv({
        storage: { aidlp_scan_engine: 'native', aidlp_native_max: 500 * 1024 * 1024 },
        byKind: { file: { verdict: sensitive('big.pdf'), delay: 20 } },
      });
      await wait(20);          // let content.js read the engine out of storage
      onNative.fileInput.files = [big()];
      onNative.fire('change', { target: onNative.fileInput, composedPath: () => [onNative.fileInput] });
      await wait(600);
      check('cap: the same file is scanned by the local host, which takes 500 MB',
        onNative.state.streamed.length === 1,
        JSON.stringify(onNative.state.streamed));
    }

    // Before the host has ever answered we do not know its cap. Guessing
    // upwards buys a long hold that then fails; the host's default (500 MB) is
    // assumed until it reports one.
    {
      const env = makeEnv({
        storage: { aidlp_scan_engine: 'native' },
        byKind: { file: { verdict: sensitive('big.pdf'), delay: 20 } },
      });
      await wait(20);
      env.fileInput.files = [mkFile('big.pdf', { size:1001*1024*1024, text:'x' })];
      env.fire('change', { target: env.fileInput, composedPath: () => [env.fileInput] });
      await wait(300);
      const entry = env.state.posted.find((e) => e && e.event === 'upload');
      check('cap: an unknown host cap falls back rather than guessing upwards',
        !env.state.streamed.length && entry && entry.detail.includes('cap not yet known'),
        entry && entry.detail);
    }

    // The server accepts 20 MB, so the server path refuses anything larger
    // up front instead of uploading it to be refused (K-2).
    {
      const env = makeEnv({
        storage: { aidlp_scan_engine: 'api' },
        byKind: { file: { verdict: sensitive('big.pdf'), delay: 20 } },
      });
      await wait(20);
      env.fileInput.files = [mkFile('big.pdf', { size: 21 * 1024 * 1024, text: 'x' })];
      env.fire('change', { target: env.fileInput, composedPath: () => [env.fileInput] });
      await wait(300);
      const entry = env.state.posted.find((e) => e && e.event === 'upload');
      check('cap: the server path stops at the server\'s 20 MB',
        !env.state.streamed.length && entry && /too large for the DLP server/.test(entry.detail || ''),
        entry && entry.detail);
    }

    // A site that takes nothing we dispatch must be REPORTED, not reported as
    // sent. The trap is our own status pill: it says
    // "Scanning “hr.txt” before upload…", it is mounted in document.body, and
    // reading it back as the page's own text is what made a lost Grok upload
    // log as "Replaced and sent: Yes".
    {
      const env = makeEnv({
        hostname: 'grok.com', acceptsFiles: false, withPanel: true,
        byKind: { file: { verdict: sensitive('hr.txt'), delay: 20 } },
      });
      pick(env, 'hr.txt');
      await wait(6000);

      const entry = env.state.posted.find((e) => e && e.event === 'upload');
      check('handback: a page that takes nothing is not recorded as sent',
        entry && entry.sent === false, entry && `sent=${entry.sent}`);
      const said = env.state.panelStatus.map((p) => `${p.text}[${p.tone}]`).join(' | ');
      check('handback: the user is told to pick the file again',
        /could not re-attach/i.test(said), said);
      // A dragenter with no matching dragleave leaves the site's "drop a file
      // here" overlay up over the whole conversation: the upload lands and the
      // page looks wedged.
      const seq = env.state.replayed.map((r) => r.type);
      check('handback: the synthetic drag is unwound after the drop',
        seq.indexOf('dragleave') > seq.indexOf('drop') &&
        seq.indexOf('dragend') > seq.indexOf('drop'),
        seq.join(','));

      check('handback: every route was tried before giving up',
        env.state.replayed.some((r) => r.type === 'drop' && r.files > 0) &&
        env.state.replayed.some((r) => r.type === 'paste' && r.files > 0),
        env.state.replayed.map((r) => `${r.type}:${r.files}`).join(','));
    }

    // statusBusy/statusDone are a ref-counted pair and the console's ring keeps
    // spinning until it is told the scan ended. Every way a file gate can end
    // has to report a final, non-busy status — including the ones that let the
    // upload through after changing it.
    {
      const endings = [
        ['sanitize', {}, sensitive('hr.txt')],
        ['warn', { files: { onSensitive: 'warn' } }, sensitive('hr.txt')],
        ['block', { files: { onSensitive: 'block' } }, sensitive('hr.txt')],
        ['clean', {}, { ok: true, kind: 'file', engine: 'native', danger: false, name: 'hr.txt' }],
        ['unscannable', {}, { ok: false, kind: 'file', engine: 'native', name: 'hr.txt',
                              unscanned: true, error: 'unscanned (no text layer)' }],
      ];
      for (const [label, policy, verdict] of endings) {
        const env = makeEnv({ withPanel: true, policy, byKind: { file: { verdict, delay: 20 } } });
        pick(env, 'hr.txt');
        await wait(300);
        const last = env.state.panelStatus[env.state.panelStatus.length - 1];
        check(`native: the console stops spinning after a ${label} upload`,
          !!last && last.tone !== 'busy',
          env.state.panelStatus.map((s) => s.tone).join(' -> ') || 'nothing reported');
      }
    }

    // The gate hands `replay` the files to re-attach, but the protection-off
    // shortcut calls it with nothing at all — it never scanned, so it has no
    // list to pass. That path has to fall back to the originals.
    {
      const env = makeEnv({
        policy: { enabled: false },
        byKind: { file: { verdict: sensitive('hr.txt'), delay: 20 } },
      });
      env.addPageListener('change');
      pick(env, 'hr.txt');
      await wait(300);
      check('native: protection off still re-attaches the original file',
        env.state.pageSawFiles === 1 && !env.state.warnings.length,
        `pageSaw=${env.state.pageSawFiles} warnings=${env.state.warnings.join('|')}`);
    }

    // A sanitized upload is an edit to what the user sent, so it has to leave a
    // trace — otherwise the file silently changes between picker and chat.
    //
    // WHICH trace matters: only 'remove' deletes the value. mask, label and
    // hash leave a substitute behind, and logging those as a redaction claims
    // the data was taken out of a file that still carries a masked copy of it.
    {
      const modes = [
        ['mask', 'replace', 'replacement', 'masked in'],
        ['label', 'replace', 'replacement', 'labelled in'],
        ['hash', 'replace', 'replacement', 'pseudonym in'],
        ['remove', 'redact', 'redaction', 'removed from'],
      ];
      for (const [mode, action, type, phrase] of modes) {
        const env = makeEnv({
          byKind: { file: { verdict: sensitive('hr.txt', { mode }), delay: 20 } },
        });
        pick(env, 'hr.txt');
        await wait(300);
        const entry = env.state.posted.find((e) => e && e.event === 'upload');
        check(`native: a ${mode} upload is recorded as a ${type}`,
          !!entry && entry.action === action && entry.type === type &&
          (entry.items || []).every((i) => i.action === action),
          entry ? `${entry.action}/${entry.type}/${entry.status}` : 'no entry');
        check(`native: a ${mode} upload says what was done, not just that it was`,
          !!entry && entry.detail.includes(phrase), entry && entry.detail);
      }
    }

    // No mode on the verdict (an older worker) must not silently claim the
    // strongest outcome — the host's own default is mask.
    {
      const v = sensitive('hr.txt');
      delete v.mode;
      const env = makeEnv({ byKind: { file: { verdict: v, delay: 20 } } });
      pick(env, 'hr.txt');
      await wait(300);
      const entry = env.state.posted.find((e) => e && e.event === 'upload');
      check('native: a verdict with no mode falls back to masking, not removal',
        !!entry && entry.action === 'replace' && entry.detail.includes('masked in'),
        entry ? `${entry.action}: ${entry.detail}` : 'no entry');
    }
  }

  // A file still scanning must hold the prompt too.
  {
    const env = makeEnv({
      initialText: 'see attached',
      byKind: {
        text: { verdict: { ok: true, kind: 'text', danger: false }, delay: 10 },
        file: { verdict: { ok: true, kind: 'file', danger: false, name: 'doc.pdf' }, delay: 400 },
      },
    });
    env.fire('drop', { dataTransfer: { files: [mkFile('doc.pdf', { size: 12, type: 'application/pdf', lastModified: 6 })] } });
    await wait(30);
    env.fire('keydown', { key: 'Enter' });
    await wait(150);
    check('in-flight file: prompt still held', env.state.sendClicks === 0, `clicks=${env.state.sendClicks}`);
    await wait(600);
    check('in-flight file: released once ALL scans finish', env.state.sendClicks === 1, `clicks=${env.state.sendClicks}`);
  }

  // ===== adapters / probe ================================================
  {
    const env = makeEnv({ hostname: 'example.com' });
    check('unlisted origin: extension inert', Object.keys(env.listeners).length === 0);
  }
  {
    const env = makeEnv({ hostname: 'notchatgpt.com' });
    check('lookalike host does NOT match an adapter', Object.keys(env.listeners).length === 0);
  }
  {
    const env = makeEnv({ hostname: 'gemini.google.com' });
    check('listed origin resolves its adapter', Object.keys(env.listeners).length > 0);
  }
  // A tool nobody shipped an adapter for. The worker registers the content
  // script from the policy's site list; content.js checks that list again
  // before attaching, so the two gates are independent.
  {
    const env = makeEnv({
      hostname: 'chat.mistral.ai',
      policy: { sites: [{ host: 'chat.mistral.ai', label: 'Mistral' }] }
    });
    check('policy site: inert until the policy is read', Object.keys(env.listeners).length === 0);
    await wait(30);
    check('policy site: gates once the policy names it',
      Object.keys(env.listeners).length > 0,
      Object.keys(env.listeners).join(','));
  }
  // The same host with the policy NOT naming it must stay inert, or the
  // registration would be the only thing standing between us and every page.
  {
    const env = makeEnv({
      hostname: 'chat.mistral.ai',
      policy: { sites: [{ host: 'some.other.ai' }] }
    });
    await wait(30);
    check('policy site: a host the policy does not name stays inert',
      Object.keys(env.listeners).length === 0,
      Object.keys(env.listeners).join(','));
  }
  {
    const env = makeEnv({ inShadow: true, initialText: 'typed in a shadow root' });
    env.fire('keydown', { key: 'Enter' });
    await wait(150);
    check('shadow DOM: composer inside a shadow root is gated', env.state.prevented === 1);
  }
  {
    const env = makeEnv({ composerTag: 'TEXTAREA', initialText: 'in a textarea' });
    env.fire('keydown', { key: 'Enter' });
    await wait(150);
    check('textarea composer is gated', env.state.prevented === 1 && env.state.sendClicks === 1);
  }

  const notProtecting = (s) => s.warnings.filter((w) => w.includes('NOT PROTECTING'));
  {
    const env = makeEnv({ noSendButton: true, compressTime: true, initialText: 'x' });
    await wait(300);
    check('probe: missing send button is not a failure', notProtecting(env.state).length === 0,
      JSON.stringify(env.state.warnings));
  }
  {
    const env = makeEnv({ noComposer: true, compressTime: true });
    await wait(400);
    check('probe: missing composer IS reported once', notProtecting(env.state).length === 1,
      JSON.stringify(env.state.warnings));
  }
  {
    const env = makeEnv({ noComposer: true, isSubframe: true, compressTime: true });
    await wait(400);
    check('probe: subframe with no composer stays silent', notProtecting(env.state).length === 0);
  }

  {
    let threw = null, env = null;
    try { env = makeEnv({ debugOn: true, initialText: 'x' }); } catch (e) { threw = e; }
    check('DEBUG=true: loads without throwing', !threw, threw ? `${threw.name}: ${threw.message}` : '');
    if (env) {
      env.fire('keydown', { key: 'Enter' });
      await wait(150);
      check('DEBUG=true: gate still works', env.state.sendClicks === 1);
    }
  }

  // ===== editors that fight back ========================================
  const SENSITIVE = {
    ok: true, kind: 'text', danger: true,
    removedValues: ['neha.jai@arc.cosm'], matchedPatterns: ['EMAIL'],
  };

  {
    // M365 Copilot: execCommand reports success, the editor restores its text.
    // Redaction must NOT claim success, and the prompt must stay unsent.
    // Copilot has no built-in adapter; an admin adds it through the policy's
    // site list, so these editor tests reach it that way.
    const env = makeEnv({
      hostname: 'm365.cloud.microsoft', editorQuirk: 'restores',
      initialText: 'neha.jai@arc.cosm', verdict: SENSITIVE, compressTime: true,
      policy: { sites: [{ host: 'm365.cloud.microsoft', label: 'Microsoft 365 Copilot' }] },
    });
    await wait(30);
    env.fire('keydown', { key: 'Enter' });
    await wait(600);
    check('restoring editor: prompt is NOT sent', env.state.sendClicks === 0,
      `clicks=${env.state.sendClicks}`);
    check('restoring editor: failure is reported, not silent',
      env.state.warnings.some((w) => w.includes('could not remove sensitive text')),
      JSON.stringify(env.state.warnings));
  }

  {
    // M365 Copilot's real shape: <span contenteditable> driven by Fluent's
    // model. execCommand and DOM writes are ignored; only paste gets through.
    const env = makeEnv({
      hostname: 'm365.cloud.microsoft', editorQuirk: 'pasteOnly',
      initialText: 'neha.jian@arcod.ocm ok', verdict: {
        ok: true, kind: 'text', danger: true,
        removedValues: ['neha.jian@arcod.ocm'], matchedPatterns: ['EMAIL'],
      },
      policy: { sites: [{ host: 'm365.cloud.microsoft', label: 'Microsoft 365 Copilot' }] },
    });
    await wait(30);
    env.fire('keydown', { key: 'Enter' });
    await wait(400);
    check('paste-only editor: span removed via the paste path',
      !env.getText().includes('neha.jian@arcod.ocm'), JSON.stringify(env.getText()));
    check('paste-only editor: rest of the text kept', env.getText().includes('ok'),
      JSON.stringify(env.getText()));
    check('paste-only editor: prompt still not sent', env.state.sendClicks === 0);
  }

  {
    // React-controlled textarea: el.value = x is swallowed, but the prototype's
    // native setter works. Redaction must escalate to it and succeed.
    const env = makeEnv({
      composerTag: 'TEXTAREA', editorQuirk: 'controlled',
      initialText: 'neha.jai@arc.cosm ok', verdict: SENSITIVE,
    });
    env.fire('keydown', { key: 'Enter' });
    await wait(400);
    check('controlled field: span removed via the native setter',
      !env.getText().includes('neha.jai@arc.cosm'), JSON.stringify(env.getText()));
    check('controlled field: rest of the text kept', env.getText().includes('ok'),
      JSON.stringify(env.getText()));
    check('controlled field: prompt still not sent', env.state.sendClicks === 0);
  }

  {
    // M365 Copilot's shape: an adapter selector matches an outer wrapper whose
    // text is nearly empty, while the real editor sits inside it. Tracking the
    // wrapper meant buffering 2 chars while 21 were on screen, and writing the
    // redaction to the wrong element.
    const FULL = 'neha.jasid@najsdn.cin ok';
    const env = makeEnv({
      hostname: 'm365.cloud.microsoft', wrapperComposer: true, initialText: FULL,
      policy: { sites: [{ host: 'm365.cloud.microsoft', label: 'Microsoft 365 Copilot' }] },
    });
    await wait(30);
    env.fire('input');
    env.fire('keydown', { key: 'Enter' });
    const scanned = textScans(env.state)[0];
    check('wrapper: scans the real editor, not the near-empty wrapper',
      scanned && scanned.text === FULL,
      `scanned=${JSON.stringify(scanned && scanned.text)}`);
  }

  // ===== policy engine ===================================================
  const hit = (pattern, value) => ({
    ok: true, kind: 'text', danger: true,
    matchedPatterns: [pattern], removedValues: [value],
    matches: [{ pattern, value }],
  });
  const historyOf = (env) => env.state.storage.aidlp_history || [];

  {
    // Default for PAN is redact, and sendAfterRedact is off → strip and hold.
    const env = makeEnv({ initialText: 'my PAN is ABCPD1234E ok', verdict: hit('PAN', 'ABCPD1234E') });
    await wait(30);
    env.fire('keydown', { key: 'Enter' });
    await wait(400);
    check('policy: PAN redacts and holds', env.state.sendClicks === 0 && !env.getText().includes('ABCPD1234E'),
      `clicks=${env.state.sendClicks} text=${JSON.stringify(env.getText())}`);
  }

  {
    // Default for CreditCard is block — held, and NOT redacted (the user deals
    // with it), which is what distinguishes block from redact.
    const env = makeEnv({ initialText: 'card 4111 1111 1111 1111', verdict: hit('CreditCard', '4111 1111 1111 1111') });
    await wait(30);
    env.fire('keydown', { key: 'Enter' });
    await wait(400);
    check('policy: CreditCard blocks without redacting',
      env.state.sendClicks === 0 && env.getText().includes('4111'),
      `clicks=${env.state.sendClicks} text=${JSON.stringify(env.getText())}`);
  }

  {
    // IPv4 defaults to warn — it should still SEND.
    const env = makeEnv({ initialText: 'server is 10.0.0.7', verdict: hit('IPv4', '10.0.0.7') });
    await wait(30);
    env.fire('keydown', { key: 'Enter' });
    await wait(400);
    check('policy: warn still sends', env.state.sendClicks === 1, `clicks=${env.state.sendClicks}`);
    check('policy: warn leaves the text alone', env.getText().includes('10.0.0.7'));
  }

  {
    // The warning has to SURVIVE the send. It used to be raised and then
    // hidden in the same tick by the gate closing, so the user never saw it.
    const env = makeEnv({ initialText: 'server is 10.0.0.7', verdict: hit('IPv4', '10.0.0.7'), withPanel: true });
    await wait(30);
    env.fire('keydown', { key: 'Enter' });
    await wait(400);
    const last = env.state.panelStatus[env.state.panelStatus.length - 1];
    check('warn: the last status after the send is the warning',
      last && last.text === 'Sent — 1× IPv4 flagged' && last.tone === 'warn',
      JSON.stringify(env.state.panelStatus));
    // The shim's nodes have no isConnected, so each render appends a fresh pill;
    // the newest one is what is on screen.
    const pill = env.sandbox.document.body.children.filter((c) => c.id === '__ai_dlp_status__').pop();
    check('warn: the pill is still on screen after the send',
      pill && pill.style.display !== 'none' && /Sent — 1× IPv4 flagged/.test(pill.textContent),
      pill ? `display=${pill.style.display} text=${pill.textContent}` : 'no pill');
  }

  {
    // The local host's real reply for a warn-only prompt: danger false, no
    // matches, the finding in `warnings`. evaluate() used to skip any verdict
    // without danger, so this case warned nobody even before the pill bug.
    const hostWarnOnly = {
      ok: true, kind: 'text', engine: 'native', danger: false,
      removedValues: [], replacements: [], matches: [],
      warnings: [{ pattern: 'IPv4', policyId: 'pol-infra', policyName: 'Infrastructure', source: 'regex' }],
    };
    const env = makeEnv({ initialText: 'server 10.20.30.40 is down', verdict: hostWarnOnly, withPanel: true });
    await wait(30);
    env.fire('keydown', { key: 'Enter' });
    await wait(400);
    check('warn (host shape): still sends, unchanged', env.state.sendClicks === 1 && env.getText().includes('10.20.30.40'));
    const last = env.state.panelStatus[env.state.panelStatus.length - 1];
    check('warn (host shape): the user is told',
      last && last.text === 'Sent — 1× IPv4 flagged' && last.tone === 'warn', JSON.stringify(env.state.panelStatus));
    const h = historyOf(env)[0];
    check('warn (host shape): history records a warning with its policy',
      h && h.action === 'warn' && h.sent === true && h.items[0].category === 'IPv4' && h.items[0].policyId === 'pol-infra',
      JSON.stringify(h));
  }

  {
    // A clean send needs no pill: the spinner just goes away.
    const env = makeEnv({ initialText: 'a clean prompt', withPanel: true });
    await wait(30);
    env.fire('keydown', { key: 'Enter' });
    await wait(300);
    const last = env.state.panelStatus[env.state.panelStatus.length - 1];
    check('warn: a clean send ends with no status', !last || last.text === null || last.text === undefined,
      JSON.stringify(env.state.panelStatus));
  }

  {
    // The noisy patterns default to allow, so ordinary prose is not eaten.
    const env = makeEnv({ initialText: 'the request was declined', verdict: hit('SWIFT', 'declined') });
    await wait(30);
    env.fire('keydown', { key: 'Enter' });
    await wait(400);
    check('policy: noisy SWIFT default (allow) does not touch prose',
      env.state.sendClicks === 1 && env.getText().includes('declined'),
      `clicks=${env.state.sendClicks} text=${JSON.stringify(env.getText())}`);
  }

  {
    const env = makeEnv({
      initialText: 'my PAN is ABCPD1234E ok', verdict: hit('PAN', 'ABCPD1234E'),
      policy: { sendAfterRedact: true },
    });
    await wait(30);
    env.fire('keydown', { key: 'Enter' });
    await wait(400);
    check('policy: sendAfterRedact strips then sends',
      env.state.sendClicks === 1 && !env.getText().includes('ABCPD1234E'),
      `clicks=${env.state.sendClicks} text=${JSON.stringify(env.getText())}`);
  }

  {
    const env = makeEnv({
      initialText: 'my PAN is ABCPD1234E', verdict: hit('PAN', 'ABCPD1234E'),
      policy: { enabled: false },
    });
    await wait(30);
    env.fire('keydown', { key: 'Enter' });
    await wait(400);
    check('policy: disabled lets everything through untouched',
      env.state.sendClicks === 1 && env.getText().includes('ABCPD1234E'),
      `clicks=${env.state.sendClicks}`);
  }

  {
    // A user override must beat the default.
    const env = makeEnv({
      initialText: 'mail me at a.b@example.com', verdict: hit('EMAIL', 'a.b@example.com'),
      policy: { categories: { EMAIL: 'allow' } },
    });
    await wait(30);
    env.fire('keydown', { key: 'Enter' });
    await wait(400);
    check('policy: user override (EMAIL=allow) beats the default',
      env.state.sendClicks === 1 && env.getText().includes('a.b@example.com'),
      `clicks=${env.state.sendClicks}`);
  }

  {
    // Extension blocklist is evaluated before the bytes are read, so nothing is
    // uploaded to the scanner at all.
    const env = makeEnv({});
    await wait(30);
    env.fileInput.files = [mkFile('Setup.exe', { size: 10 })];
    env.fire('change', { target: env.fileInput, composedPath: () => [env.fileInput] });
    await wait(200);
    check('policy: blocked extension never reaches the scanner',
      fileScans(env.state).length === 0, `fileScans=${fileScans(env.state).length}`);
  }

  // ---- history ---------------------------------------------------------
  {
    const env = makeEnv({ initialText: 'my PAN is ABCPD1234E', verdict: hit('PAN', 'ABCPD1234E') });
    await wait(30);
    env.fire('keydown', { key: 'Enter' });
    await wait(500);
    const h = historyOf(env);
    check('history: the action is recorded', h.length === 1 && h[0].action === 'redact',
      JSON.stringify(h));
    check('history: records the category and count',
      h[0] && (h[0].items || []).some((i) => i.category === 'PAN' && i.count === 1),
      JSON.stringify(h[0] && h[0].items));

    // The point of the whole design: a DLP tool must not become the leak.
    check('history: NEVER stores the detected value',
      !JSON.stringify(h).includes('ABCPD1234E'), JSON.stringify(h));
  }

  // ===== backend policies (Phase 1: read-only, server-authoritative) =====
  const POLICY_OK = {
    ok: true, version: 3, policies: [
      { id: 'pol-contact', name: 'Personal contact details', description: 'Emails and mobiles.',
        category: 'Personal data', status: 'active', action: 'block', detectors: ['EMAIL', 'Mobile'] },
      { id: 'pol-loose', name: 'Loose numeric patterns', description: 'Noisy rules.',
        category: 'Under review', status: 'inactive', action: 'block', detectors: ['SWIFT'] },
    ]
  };

  {
    // The backend action must beat the built-in default (EMAIL defaults to
    // redact; this policy says block).
    const env = makeEnv({
      initialText: 'mail me at a.b@example.com', verdict: hit('EMAIL', 'a.b@example.com'),
      policiesResponse: POLICY_OK,
    });
    await env.sandbox.AIDLP_POLICY.refreshPolicies();
    env.fire('keydown', { key: 'Enter' });
    await wait(400);
    check('policies: backend action overrides the built-in default',
      env.state.sendClicks === 0 && env.getText().includes('a.b@example.com'),
      `clicks=${env.state.sendClicks} text=${JSON.stringify(env.getText())}`);
  }

  {
    // An inactive policy is not enforced.
    const env = makeEnv({
      initialText: 'the request was declined', verdict: hit('SWIFT', 'declined'),
      policiesResponse: POLICY_OK,
    });
    await env.sandbox.AIDLP_POLICY.refreshPolicies();
    env.fire('keydown', { key: 'Enter' });
    await wait(400);
    check('policies: an inactive policy is not enforced',
      env.state.sendClicks === 1 && env.getText().includes('declined'),
      `clicks=${env.state.sendClicks}`);
  }

  {
    // Policy API down: enforcement must degrade to the built-in defaults rather
    // than falling open entirely.
    const env = makeEnv({
      initialText: 'my PAN is ABCPD1234E', verdict: hit('PAN', 'ABCPD1234E'),
      policiesResponse: { ok: false, error: 'unreachable' },
    });
    const r = await env.sandbox.AIDLP_POLICY.refreshPolicies();
    check('policies: API failure is surfaced as an error state', r.status === 'error', r.status);

    env.fire('keydown', { key: 'Enter' });
    await wait(400);
    check('policies: enforcement continues on built-in defaults when the API fails',
      env.state.sendClicks === 0 && !env.getText().includes('ABCPD1234E'),
      `clicks=${env.state.sendClicks} text=${JSON.stringify(env.getText())}`);
  }

  {
    const env = makeEnv({ policiesResponse: { ok: true, version: 1, policies: [] } });
    const r = await env.sandbox.AIDLP_POLICY.refreshPolicies();
    check('policies: no applicable policies is its own state', r.status === 'empty', r.status);
  }

  // ===== history records ==================================================
  {
    const env = makeEnv({
      initialText: 'my PAN is ABCPD1234E', verdict: hit('PAN', 'ABCPD1234E'),
      policiesResponse: {
        ok: true, version: 3, policies: [{
          id: 'pol-tax', name: 'Tax identifiers', description: 'PAN/GSTIN.',
          category: 'Identity', status: 'active', action: 'redact', detectors: ['PAN'],
        }]
      },
    });
    await env.sandbox.AIDLP_POLICY.refreshPolicies();
    env.fire('keydown', { key: 'Enter' });
    await wait(500);

    const h = (env.state.storage.aidlp_history || [])[0];
    check('history: records an action type', h && h.type === 'redaction', h && h.type);
    check('history: records a result status', !!(h && h.status), h && h.status);
    check('history: records a timestamp', !!(h && h.at));
    check('history: names the governing policy',
      h && h.policyName === 'Tax identifiers' && h.policyId === 'pol-tax',
      h && `${h.policyId}/${h.policyName}`);
    check('history: pushed to the backend for later retrieval',
      env.state.posted.some((e) => e && e.type === 'redaction'),
      JSON.stringify(env.state.posted.map((e) => e && e.type)));
    check('history: the backend copy carries no matched values',
      !JSON.stringify(env.state.posted).includes('ABCPD1234E'));
  }

  {
    // A clean prompt is still recorded, as a scan.
    const env = makeEnv({ initialText: 'nothing sensitive', verdict: { ok: true, kind: 'text', danger: false } });
    env.fire('keydown', { key: 'Enter' });
    await wait(400);
    const h = (env.state.storage.aidlp_history || [])[0];
    check('history: a clean prompt is recorded as a scan', h && h.type === 'scan', h && h.type);
  }

  {
    // Backend history merges with the session's own.
    const env = makeEnv({
      initialText: 'my PAN is ABCPD1234E', verdict: hit('PAN', 'ABCPD1234E'),
      historyResponse: { ok: true, entries: [
        { id: 'h-old', clientId: 'c-old', at: Date.now() - 90000, tool: 'gemini',
          event: 'submit', type: 'block', status: 'Blocked', items: [] },
      ] },
    });
    env.fire('keydown', { key: 'Enter' });
    await wait(500);

    const res = await env.sandbox.AIDLP_POLICY.loadHistory();
    check('history: session and backend entries are merged',
      res.entries.length === 2 && res.remoteStatus === 'ok',
      `n=${res.entries.length} status=${res.remoteStatus}`);
    check('history: newest first', res.entries[0].at >= res.entries[1].at);
    check('history: backend entries are tagged as such',
      res.entries.some((e) => e.source === 'backend') && res.entries.some((e) => e.source === 'session'));
  }

  {
    // The backend echoes the session's own entry back; it must appear once.
    const env = makeEnv({ initialText: 'x', verdict: { ok: true, kind: 'text', danger: false } });
    env.fire('keydown', { key: 'Enter' });
    await wait(400);
    const mine = (env.state.storage.aidlp_history || [])[0];
    const echo = { ok: true, entries: [Object.assign({}, mine, { id: 'h-server' })] };

    const orig = env.sandbox.chrome.runtime.sendMessage;
    env.sandbox.chrome.runtime.sendMessage = (msg, cb) => {
      if (msg && msg.type === 'AI_DLP_HISTORY_GET') { setTimeout(() => cb(echo), 0); return; }
      return orig(msg, cb);
    };
    const res = await env.sandbox.AIDLP_POLICY.loadHistory();
    check('history: the backend echo of a session entry is not duplicated',
      res.entries.length === 1, `n=${res.entries.length}`);
  }

  {
    const env = makeEnv({ historyResponse: { ok: false, error: 'unreachable' } });
    const res = await env.sandbox.AIDLP_POLICY.loadHistory();
    check('history: API failure degrades to session-only',
      res.remoteStatus === 'error' && !!res.error, `${res.remoteStatus} ${res.error}`);
    check('history: empty history is not an error',
      Array.isArray(res.entries) && res.entries.length === 0);
  }

  // ===== floating console ================================================
  // Not a DOM test (no jsdom here) — these are the properties that would break
  // silently on a real page, which a syntax check would not catch.
  {
    const panel = fs.readFileSync(path.join(ROOT, 'panel.js'), 'utf8');
    const manifest = JSON.parse(fs.readFileSync(path.join(ROOT, 'manifest.json'), 'utf8'));

    check('console: loaded as a content script', (manifest.content_scripts[0].js || []).includes('panel.js'));
    check('console: storage permission declared', (manifest.permissions || []).includes('storage'));
    check('console: isolated in a shadow root', /attachShadow/.test(panel));

    // The logo must not be a fetched resource. An <img> at a chrome-extension://
    // or data: URL is subject to the HOST page's CSP, and M365 ships a strict
    // one — the logo would silently blank. Inline SVG fetches nothing.
    // Scan the CODE, not the comment that explains this very rule.
    const code = panel.replace(/\/\*[\s\S]*?\*\//g, '');
    const fetchesAnything = /<img\b/i.test(code) || /\bsrc\s*=/.test(code)
      || /url\(\s*['"]?https?:/i.test(code) || /runtime\.getURL/.test(code);
    check('console: no externally-fetched assets (CSP-proof logo)', !fetchesAnything,
      fetchesAnything ? (code.match(/.*(<img\b|\bsrc\s*=|runtime\.getURL).*/i) || [''])[0].trim() : '');

    check('console: neutral branding (no legacy brand red)',
      !panel.includes('#E7303B'));

    // The dotted grip is the ONLY drag handle — makeDraggable must be wired to
    // it and to nothing else, or dragging starts fighting clicking again.
    // Lookbehind excludes the declaration, leaving only call sites.
    const callSites = code.match(/(?<!function )\bmakeDraggable\([^)]*\)/g) || [];
    check('console: only the grip is draggable',
      callSites.length === 1 && /\.grip/.test(callSites[0]),
      callSites.join(' | '));
    check('console: grip is rendered in every state', /class="grip"/.test(code));

    // Grows away from the nearest edge. Pinned by `left` on the right-hand side,
    // the 372px panel would run off-screen.
    check('console: anchors by right edge when on the right half',
      /ui\.style\.right\s*=/.test(code) && /innerWidth\s*\/\s*2/.test(code));

    // Same problem on the vertical axis: pinned by `top`, the panel grows
    // DOWNWARD and takes the dock off the bottom of the screen.
    check('console: anchors by bottom edge when on the lower half',
      /ui\.style\.bottom\s*=/.test(code) && /innerHeight\s*\/\s*2/.test(code));
    check('console: column order flips so the panel lands in free space',
      /column-reverse/.test(code));

    // The DOCK is corner-anchored (above); the PANEL is not. It opens centred,
    // because at 372px it was cramped against an edge and the dock can be
    // dragged anywhere, so "beside the dock" landed somewhere different each
    // time. The stage is the full-viewport flex container that centres it.
    check('console: panel opens in a centred stage',
      /\.stage\s*\{[^}]*position:\s*fixed/.test(code) &&
      /\.stage\s*\{[^}]*inset:\s*0/.test(code) &&
      /align-items:\s*center/.test(code) && /justify-content:\s*center/.test(code));
    check('console: panel markup nested inside the stage',
      /<div class="stage">[\s\S]{0,120}<div class="panel">/.test(code));

    // The stage covers the viewport. If it took pointer events it would become
    // a modal scrim, swallowing clicks meant for the page and defeating the
    // outside-click dismiss.
    check('console: stage does not take pointer events',
      /\.stage\s*\{[^}]*pointer-events:\s*none/.test(code) &&
      /\.panel\s*\{[^}]*pointer-events:\s*auto/.test(code));

    // The open animation starts from the dock so the panel appears to come out
    // of the icon that was clicked, wherever the dock has been dragged to.
    check('console: panel animates from the dock to the centre',
      /flyToCentre/.test(code) && /--fx/.test(code) && /--fy/.test(code) &&
      /function setFlightOrigin/.test(code));
    check('console: flight origin measured from the dock rect',
      /function setFlightOrigin[\s\S]{0,600}dockRect\(\)/.test(code));
    check('console: panel height capped to the viewport',
      /function fitPanel[\s\S]{0,400}maxHeight/.test(code) &&
      /function fitPanel[\s\S]{0,400}innerHeight/.test(code));

    // Anchoring off the wrapper would make the dock jump when the panel opens,
    // because the wrapper's size changes and the dock's does not.
    check('console: position anchors on the dock, not the wrapper',
      /function dockRect/.test(code) && !/ox = r\.left/.test(code));
    check('console: re-anchors when the window resizes',
      /addEventListener\('resize'[\s\S]{0,160}applyPosition/.test(code));

    // Icons must exist while collapsed or there is no start value to animate
    // from, and the reveal class has to land on a later frame.
    check('console: icons pre-rendered for the open animation',
      /\.cell\.icon\s*\{[^}]*width:\s*0/.test(code) && /dock\.expanded \.cell\.icon/.test(code));
    check('console: expand class applied on a later frame',
      /requestAnimationFrame/.test(code));
    check('console: collapsed icons are unclickable',
      /\.cell\.icon\s*\{[^}]*pointer-events:\s*none/.test(code));
    // Policies are no longer read-only for everyone: an admin can enable and
    // disable them. What must stay true is that the console never edits the
    // policy set LOCALLY — every write goes to the server, so a user cannot
    // quietly relax enforcement in their own browser.
    check('console: no local policy writes',
      !/data-cat=/.test(code) && !/P\(\)\.save\(/.test(code) && !/P\(\)\.reset\(/.test(code));
    check('console: policy edits go through the server',
      /P\(\)\.setPolicyStatus\(/.test(code));

    // The toggle must be behind the role check, or every user gets an admin UI.
    check('console: toggles gated on the admin role',
      /P\(\)\.isAdmin\(\)/.test(code) &&
      /admin \? toggleHtml\(pol\) : ''/.test(code));
    check('console: role change repaints an open panel',
      /P\(\)\.onChange\([\s\S]{0,300}renderPolicies\(\)/.test(code));

    // The toggle sits inside a row that opens a detail view. Without this the
    // detail view opens behind the switch on every flip.
    check('console: toggling does not open the row detail',
      /data-toggle[\s\S]{0,900}stopPropagation/.test(code));

    // An optimistic switch that silently fails to save is worse than one that
    // refuses: the user believes enforcement changed when it did not.
    check('console: a failed save is rolled back and reported',
      /Not saved/.test(code) && /input\.checked = !input\.checked/.test(code));

    // The toggle's track and knob are <span>s. A DESCENDANT rule on the detail
    // row (`.kv span`) therefore matched them and forced the 96px key-column
    // width onto the track, which has no intrinsic width of its own — it
    // rendered nearly three times its intended size. Scope it to direct
    // children.
    check('console: key-column width does not reach the toggle',
      /\.kv > span\s*\{[^}]*width:\s*96px/.test(code) &&
      !/\.kv span\s*\{/.test(code));

    // Belt and braces for the same class of bug: the track carries its own
    // dimensions so no container rule can stretch it again.
    const track = (code.match(/\.tgl \.track\s*\{[^}]*\}/) || [''])[0];
    check('console: toggle track is explicitly sized',
      /width:\s*\d+px/.test(track) && /height:\s*\d+px/.test(track), track.trim());

    // The knob has to travel exactly the track width minus its own width and
    // both insets, or it overshoots the track or stops short of the edge.
    const tgl = (code.match(/\.tgl\s*\{[^}]*\}/) || [''])[0];
    const tw = +(tgl.match(/width:\s*(\d+)px/) || [])[1];
    const knob = (code.match(/\.tgl \.knob\s*\{[^}]*\}/) || [''])[0];
    const kw = +(knob.match(/width:\s*(\d+)px/) || [])[1];
    const inset = +(knob.match(/left:\s*(\d+)px/) || [])[1];
    const travel = +((code.match(/input:checked ~ \.knob \{ transform: translateX\((\d+)px\)/) || [])[1]);
    check('console: knob travel matches the track geometry',
      travel === tw - kw - inset * 2,
      `track ${tw}, knob ${kw}, inset ${inset}, travel ${travel} (expected ${tw - kw - inset * 2})`);
    check('console: policy list shows name, category, status and action',
      /pol\.name/.test(code) && /pol\.category/.test(code) &&
      /pol\.status/.test(code) && /pol\.action/.test(code));
    check('console: a policy can be opened for detail',
      /data-pol=/.test(code) && /pol\.description/.test(code) && /pol\.detectors/.test(code));
    check('console: policies can be refreshed', /data-refresh=/.test(code) && /refreshPolicies/.test(code));
    check('console: policy API failure and empty set have their own states',
      /Policies unavailable/.test(code) && /No policies apply/.test(code));

    check('console: a history entry can be opened for detail',
      /data-h=/.test(code) && /Findings/.test(code) && /toLocaleString/.test(code));
    check('console: history shows type, status and policy',
      /e\.type/.test(code) && /e\.status/.test(code) && /e\.policyName/.test(code));
    check('console: history API failure and empty set have their own states',
      /Earlier history unavailable/.test(code) && /No actions yet/.test(code));

    check('console: honours prefers-reduced-motion',
      /prefers-reduced-motion/.test(code));

    // Clicking the page closes it. Must use composedPath: an event inside a
    // shadow root is retargeted to the host, so a naive target check would read
    // our own panel as "outside" and close on every dropdown click.
    check('console: closes when the page is clicked',
      /document\.addEventListener\('pointerdown'[\s\S]{0,220}dismiss\(\)/.test(code));
    check('console: inside/outside test uses composedPath',
      /function isInsideConsole[\s\S]{0,300}composedPath/.test(code));
    check('console: Escape closes it', /e\.key === 'Escape'[\s\S]{0,40}dismiss\(\)/.test(code));

    // The dot means "new since you last looked", not "has ever happened" — an
    // indicator that never clears is one people stop reading.
    check('console: opening history clears the indicator',
      /function renderHistory[\s\S]{0,260}markSeen\(\)/.test(code));
    check('console: indicator is driven by unseen, not a lifetime total',
      /const n = unseen/.test(code) && !/counts\.(blocked|redacted)/.test(code));
    check('console: unseen count survives a reload',
      /SEEN_KEY/.test(code) && /function loadUnseen[\s\S]{0,300}h\.at/.test(code));
    // A clean prompt is not news; anything DONE to a prompt is. 'replace'
    // rewrites the prompt, so it has to be in this list — it was missed when
    // the action was added, and replacements silently skipped the badge.
    check('console: only acted-on prompts raise the indicator',
      /\['block', 'redact', 'replace', 'warn'\]\.includes\(entry\.action\)/.test(code));

    // Registered at load rather than in mount(), so it precedes content.js's
    // capture-phase handlers — those stopImmediatePropagation() on send clicks.
    const outsideIdx = code.indexOf("document.addEventListener('pointerdown'");
    const apiIdx = code.indexOf('const api = {');
    check('console: dismiss listener registers before content.js handlers',
      outsideIdx > 0 && apiIdx > 0 && outsideIdx < apiIdx,
      `listener@${outsideIdx} api@${apiIdx}`);
    check('console: offers both icons', /data-go="history"/.test(panel) && /data-go="policies"/.test(panel));
    check('console: exposes the API content.js calls',
      ['mount(', 'status(', 'record(', 'isOpen:', 'toggle:'].every((s) => panel.includes(s)));

    // content.js must never hard-depend on the panel: the gate has to work with
    // the console disabled.
    const content = CONTENT_SRC;
    const guarded = (content.match(/globalThis\.AIDLP_PANEL/g) || []).length;
    const unguarded = (content.match(/(?<!globalThis\.)\bAIDLP_PANEL\b/g) || []).length;
    check('console: content.js only touches the panel defensively', guarded > 0 && unguarded === 0,
      `guarded=${guarded} unguarded=${unguarded}`);
  }

  // ===== a failed or slow scan follows the policy, not a constant =======
  {
    // These constants were `true`, so every submit or paste whose scan timed
    // out went out unscanned whatever failOpen said.
    const content = CONTENT_SRC;
    check('fail closed: no hard-coded ALLOW_*_ON_SCAN_FAILURE constant',
      !/const ALLOW_(SEND|UPLOAD)_ON_SCAN_FAILURE/.test(content));
    check('fail closed: a timed-out submit asks the policy',
      /finishGate\(el, via, allowSendOnScanFailure\(\), 'scan-timeout'\)/.test(content));
    check('fail closed: send-on-failure reads failOpen and defaults to refusing',
      /function allowSendOnScanFailure\(\) \{\s*try \{ return POLICY\.get\(\)\.failOpen === true; \} catch \(_\) \{ return false; \}/.test(content));
    check('fail closed: a timed-out upload follows files.onUnscannable',
      /allowUploadOnScanFailure\(\), 'scan-timeout'/.test(content) &&
      /POLICY\.get\(\)\.files\.onUnscannable === 'allow'/.test(content));
    const policySrc = fs.readFileSync(path.join(ROOT, 'policy.js'), 'utf8');
    check('fail closed: failOpen defaults to false', /\bfailOpen: false,/.test(policySrc) && !/\bfailOpen: true,/.test(policySrc));
  }

  // ===== server enforces the policy set =================================
  {
    // The extension mirrors the server's policy set, but the SERVER is what
    // actually redacts text and rejects files. If its scan endpoints enforce
    // unconditionally, disabling a policy changes the console label and nothing
    // else — the toggle becomes cosmetic. These assert the wiring exists.
    const serverDir = fs.existsSync(path.join(ROOT, '..', 'server'))
      ? path.join(ROOT, '..', 'server')
      : path.join(ROOT, '..', 'ai-dlp-server');
    const serverPath = path.join(serverDir, 'server.js');
    if (!fs.existsSync(serverPath)) {
      shipWarnings.push(`server.js not found at ${serverPath} — server enforcement checks skipped`);
    } else {
      const srv = fs.readFileSync(serverPath, 'utf8');

      // Prompt text is scanned on the device by the local host; the server
      // never receives it, so it has no text endpoint and no regex engine.
      check('server: no /api/text endpoint', !/app\.post\('\/api\/text'/.test(srv));
      check('server: never writes prompts to text.log', !/text\.log/.test(srv));
      check('server: no server-side patterns file',
        !fs.existsSync(path.join(serverDir, 'patterns.json')));

      // ---- the replace action ----
      check('server: replace is an accepted action',
        /EDITABLE_ACTION = new Set\(\[[^\]]*'replace'/.test(srv));

      const policySrc = POLICY_SRC;
      check('policy: replace is in the action vocabulary',
        /ACTIONS = \['allow', 'warn', 'redact', 'replace', 'block'\]/.test(policySrc));
      // RANK/strictest used to sit beside ACTIONS. They were never called, and
      // the ordering they encoded contradicted the history ladder in
      // content.js. Assert they stay gone rather than get reintroduced.
      check('policy: no unused RANK/strictest table',
        !/\bRANK\b/.test(policySrc) && !/strictest/.test(policySrc));
      check('policy: replace routes to substitutions, not deletions',
        /action === 'replace'[\s\S]{0,900}result\.substitutions\.push/.test(policySrc));
      // The token is a salted hash the extension does not hold; inventing one
      // would not match what the server logged.
      check('policy: a missing token falls back to deletion',
        /token === undefined \|\| token === null/.test(policySrc));

      check('console: the composer substitutes rather than only deleting',
        /function substituteOccurrences/.test(CONTENT_SRC) &&
        /'insertText' : 'delete'/.test(CONTENT_SRC));
      check('console: replaced categories reach history',
        /\.\.\.ruling\.replaced/.test(CONTENT_SRC));

      // File blocking is a detector of pol-malware and must be gated the same way.
      check('server: file blocking gated on pol-malware',
        /function policyBlocks/.test(srv) &&
        /badExt && policyBlocks\('pol-malware'\)/.test(srv));

      // The server checks names only. It must never report an upload as a
      // clean scan, and it keeps no copy of the bytes.
      check('server: no ClamAV path',
        !/clamscan|clamdscan|CLAMSCAN_PATH|child_process/.test(srv));
      check('server: an upload is never reported as scanned',
        /scanned: false/.test(srv) && !/scanned: true/.test(srv));
      check('server: uploads are not written to disk',
        /multer\.memoryStorage\(\)/.test(srv) && !/diskStorage/.test(srv));
    }
  }

  // ===== config consistency =============================================
  {
    // A fetch to an origin missing from host_permissions fails silently and
    // looks exactly like a scan error, so assert the two agree.
    const bg = fs.readFileSync(path.join(ROOT, 'background.js'), 'utf8');
    const manifest = JSON.parse(fs.readFileSync(path.join(ROOT, 'manifest.json'), 'utf8'));
    const apiUrl = (bg.match(/const DEFAULT_API_BASE_URL = '([^']+)'/) || [])[1];

    check('background.js declares a default API base', !!apiUrl, String(apiUrl));

    const origin = apiUrl && new URL(apiUrl).origin;
    const perms = manifest.host_permissions || [];
    // `<all_urls>` covers every origin, so it satisfies this just as an explicit
    // entry does. Without this branch the check fails on a manifest that is
    // actually fine.
    const covered = perms.includes('<all_urls>')
      || perms.some((p) => p.startsWith(origin + '/') || p === origin + '/*');

    check('default API origin is in host_permissions', covered,
      `${origin} vs ${JSON.stringify(perms)}`);

    // The base is now user-settable. If host_permissions is ever narrowed to
    // named origins, a host typed into the popup will not be covered and every
    // fetch will fail silently — so the two features are only compatible while
    // the manifest grants <all_urls>.
    check('a user-set API base is reachable under host_permissions',
      perms.includes('<all_urls>'),
      `host_permissions is ${JSON.stringify(perms)} — narrowing it breaks the popup's server field`);

    // Every request has to go through the resolver, or a stale compiled-in
    // constant keeps being used on some paths after the user changes the host.
    check('no fetch uses the default constant directly',
      !/\$\{API_BASE_URL\}/.test(bg) && !/\$\{DEFAULT_API_BASE_URL\}/.test(bg));
    // Five, not six: prompt text no longer goes to the server at all (it is
    // scanned by the local host — see sendText), so /api/text is gone from the
    // list. What remains is the file upload, policies, history and the PATCH.
    check('all API calls resolve the base at call time',
      (bg.match(/\$\{await apiBase\(\)\}/g) || []).length >= 5);

    // A bad value must fall back rather than make every scan throw.
    check('a malformed base falls back to the default',
      /function normaliseApiBase/.test(bg) &&
      /normaliseApiBase\([\s\S]{0,60}\) \|\| DEFAULT_API_BASE_URL/.test(bg));
    check('the cached base is invalidated when storage changes',
      /storage\.onChanged[\s\S]{0,300}API_BASE_KEY/.test(bg));

    // popup.js and background.js are separate contexts and cannot share a
    // constant; if the storage keys drift the popup writes a value nothing reads.
    const popupJs = fs.readFileSync(path.join(ROOT, 'popup.js'), 'utf8');
    const bgKey = (bg.match(/API_BASE_KEY\s*=\s*'([^']+)'/) || [])[1];
    const popKey = (popupJs.match(/API_BASE_KEY\s*=\s*'([^']+)'/) || [])[1];
    check('popup and background agree on the API base storage key',
      !!bgKey && bgKey === popKey, `${bgKey} vs ${popKey}`);

    // ---- the local (native) engine ----
    // Three contexts read this setting — popup.js writes it, native.js routes
    // on it, content.js sizes the upload hold budget from it — and none of
    // them can share a constant. If the keys drift, choosing the local engine
    // in the popup silently changes nothing.
    const nativeJs = fs.readFileSync(path.join(ROOT, 'native.js'), 'utf8');
    const engineKeys = [
      ['native.js', (nativeJs.match(/ENGINE_KEY\s*=\s*'([^']+)'/) || [])[1]],
      ['popup.js', (popupJs.match(/ENGINE_KEY\s*=\s*'([^']+)'/) || [])[1]],
      ['content.js', (CONTENT_SRC.match(/ENGINE_KEY\s*=\s*'([^']+)'/) || [])[1]],
    ];
    check('native: every context agrees on the engine storage key',
      engineKeys.every(([, k]) => k && k === engineKeys[0][1]),
      engineKeys.map(([f, k]) => `${f}:${k}`).join(' '));

    const nativeOptsKeys = [
      ['native.js', (nativeJs.match(/NATIVE_KEY\s*=\s*'([^']+)'/) || [])[1]],
      ['popup.js', (popupJs.match(/NATIVE_KEY\s*=\s*'([^']+)'/) || [])[1]],
    ];
    check('native: popup and engine agree on the settings storage key',
      nativeOptsKeys.every(([, k]) => k && k === nativeOptsKeys[0][1]),
      nativeOptsKeys.map(([f, k]) => `${f}:${k}`).join(' '));

    // native.js and offscreen.js share one IndexedDB by name only.
    const offscreenJs = fs.readFileSync(path.join(ROOT, 'offscreen.js'), 'utf8');
    const dbName = (src) => (src.match(/DB_NAME\s*=\s*'([^']+)'/) || [])[1];
    check('native: the worker, popup and offscreen share one IndexedDB name',
      dbName(nativeJs) && dbName(nativeJs) === dbName(offscreenJs) &&
      dbName(nativeJs) === dbName(popupJs),
      `${dbName(nativeJs)} / ${dbName(offscreenJs)} / ${dbName(popupJs)}`);

    // connectNative throws without this, and the sanitize panel cannot save
    // without the other two. Each failure looks like a broken host instead of
    // a missing permission.
    for (const perm of ['nativeMessaging', 'offscreen', 'downloads']) {
      check(`manifest grants ${perm}`, (manifest.permissions || []).includes(perm),
        JSON.stringify(manifest.permissions));
    }

    // Webpack cannot see importScripts, so an un-entried native.js would be
    // missing from dist/ and the built extension would lose the local engine.
    const wp = fs.readFileSync(path.join(ROOT, 'webpack.config.js'), 'utf8');
    check('build: native.js and offscreen.js are entries',
      /native: path\.join\(SRC, 'native\.js'\)/.test(wp) &&
      /offscreen: path\.join\(SRC, 'offscreen\.js'\)/.test(wp));
    check('build: offscreen.html is copied',
      /from: path\.join\(SRC, 'offscreen\.html'\)/.test(wp));

    for (const rel of ['native.js', 'offscreen.js', 'offscreen.html']) {
      check(`native: ${rel} exists`, fs.existsSync(path.join(ROOT, rel)));
    }

    const popupMarkup = fs.readFileSync(path.join(ROOT, 'popup.html'), 'utf8');
    check('popup: offers both scan engines',
      /value="api"/.test(popupMarkup) && /value="native"/.test(popupMarkup));

    // Falling back to the server when the local engine is selected would post
    // the bytes the user chose to keep on this machine.
    check('native: a broken local host does not silently fall back to the API',
      /engine !== 'native'\) return sendFile/.test(bg) &&
      !/catch[\s\S]{0,120}return sendFile\(/.test(bg));

    // ---- icons ----
    // A manifest that names a missing icon fails to load with a message that
    // does not say which file, so check every path it declares.
    const iconSets = [
      ['icons', manifest.icons],
      ['action.default_icon', manifest.action && manifest.action.default_icon]
    ];

    check('manifest declares top-level icons',
      !!manifest.icons && Object.keys(manifest.icons).length > 0);
    // Separate key from `icons`: without it the toolbar button falls back to a
    // generic grey puzzle piece even when the top-level icons are set.
    check('manifest declares a toolbar icon',
      !!(manifest.action && manifest.action.default_icon));

    for (const [label, set] of iconSets) {
      if (!set) continue;
      for (const [declared, rel] of Object.entries(set)) {
        const file = path.join(ROOT, rel);
        if (!fs.existsSync(file)) {
          check(`${label}: ${rel} exists`, false, 'file is missing');
          continue;
        }
        const buf = fs.readFileSync(file);
        // PNG magic, then width/height from the IHDR chunk at bytes 16-23.
        const isPng = buf.length > 24 && buf.readUInt32BE(0) === 0x89504e47;
        const w = isPng ? buf.readUInt32BE(16) : 0;
        const h = isPng ? buf.readUInt32BE(20) : 0;
        check(`${label}: ${rel} is a ${declared}x${declared} PNG`,
          isPng && w === Number(declared) && h === Number(declared),
          isPng ? `actually ${w}x${h}` : 'not a PNG');
      }
    }

    // The icons directory is referenced only from manifest.json, so nothing in
    // the dependency graph pulls it in — the build has to copy it explicitly or
    // dist/ ships a manifest pointing at files that are not there.
    const wpConfig = fs.existsSync(path.join(ROOT, 'webpack.config.js'))
      ? fs.readFileSync(path.join(ROOT, 'webpack.config.js'), 'utf8') : '';
    if (wpConfig) {
      check('build copies the icons into dist',
        /'icons'\)/.test(wpConfig) && /CopyPlugin/.test(wpConfig));
    }
  }

  // ===== role selection + admin policy writes ===========================
  {
    const manifest = JSON.parse(fs.readFileSync(path.join(ROOT, 'manifest.json'), 'utf8'));
    const bg = fs.readFileSync(path.join(ROOT, 'background.js'), 'utf8');
    const policy = POLICY_SRC;

    // The role is chosen from the toolbar popup, which needs an action entry —
    // without it the popup file ships but is unreachable.
    check('popup: registered as the toolbar action',
      !!(manifest.action && manifest.action.default_popup),
      JSON.stringify(manifest.action || null));

    const popupFile = manifest.action && manifest.action.default_popup;
    check('popup: the referenced file exists',
      !!popupFile && fs.existsSync(path.join(ROOT, popupFile)), String(popupFile));

    const popupHtml = popupFile && fs.existsSync(path.join(ROOT, popupFile))
      ? fs.readFileSync(path.join(ROOT, popupFile), 'utf8') : '';
    const popupJs = fs.existsSync(path.join(ROOT, 'popup.js'))
      ? fs.readFileSync(path.join(ROOT, 'popup.js'), 'utf8') : '';

    // MV3's extension-page CSP forbids inline script. An inline handler here
    // would not run and the popup would look inert.
    check('popup: no inline script (MV3 CSP)',
      !/<script(?![^>]*\bsrc=)[^>]*>[\s\S]*?\S[\s\S]*?<\/script>/i.test(popupHtml) &&
      !/\son\w+\s*=/i.test(popupHtml));
    check('popup: offers both roles',
      /value="employee"/.test(popupHtml) && /value="admin"/.test(popupHtml));

    // popup.js and policy.js are separate contexts and cannot share a constant,
    // so the storage key is duplicated. If they drift, the popup writes a role
    // the console never reads and the toggles never appear.
    const popupKey = (popupJs.match(/ROLE_KEY\s*=\s*'([^']+)'/) || [])[1];
    const policyKey = (policy.match(/ROLE_KEY\s*=\s*'([^']+)'/) || [])[1];
    check('role: popup and policy.js agree on the storage key',
      !!popupKey && popupKey === policyKey, `${popupKey} vs ${policyKey}`);

    // An install that has never opened the popup must not be administrative.
    check('role: defaults to employee',
      /let role = 'employee'/.test(policy));
    check('role: only known roles accepted',
      /ROLES\s*=\s*\['employee', 'admin'\]/.test(policy) &&
      /ROLES\.includes/.test(policy));
    check('role: picked up from the popup without a reload',
      /storage\.onChanged[\s\S]{0,400}ROLE_KEY/.test(policy));

    // Content scripts cannot reach the network; the write has to be proxied.
    check('admin: policy update proxied through the background',
      /AI_DLP_POLICY_UPDATE/.test(bg) && /AI_DLP_POLICY_UPDATE/.test(policy));
    check('admin: update sent as PATCH', /method: 'PATCH'/.test(bg));

    // The role lives in extension storage and is trivially forged, so the
    // server-side token is the only real gate. It must actually be sent.
    check('admin: admin token forwarded when set',
      /x-aidlp-admin-token/.test(bg));

    // Optimistic edit, then reconcile. A rollback that skipped re-indexing
    // would leave enforcement following a value the UI has already reverted.
    // Rollback restores only the fields the call wrote, so changing the action
    // cannot clobber the status (or vice versa).
    check('admin: failed write rolls back and re-indexes',
      /Object\.assign\(pol, previous\); indexPolicies/.test(policy));
    check('admin: rollback snapshots only the written fields',
      /for \(const k of fields\) previous\[k\] = pol\[k\]/.test(policy));

    // The client-side name check blocks BEFORE any bytes are sent, so it has
    // its own copy of the decision. If it ignores the backend policy, the
    // server stops rejecting a disabled file type while the extension carries
    // on refusing to send it — and the toggle looks broken.
    check('policy: the file-name gate consults the backend policy',
      /function evaluateFileName[\s\S]{0,900}policyFor\(FILE_TYPE_DETECTOR\)/.test(policy) &&
      /status === 'active' && pol\.action === 'block'/.test(policy));

    // ...but it must fail CLOSED when no policy governs it. actionFor's
    // fallback is defaultAction ('redact'), which reads as "do not block" and
    // would let executables through whenever the backend is unreachable.
    check('policy: the file-name gate fails closed with no policy',
      /if \(!pol\) return 'block'/.test(policy));

    check('console: a client-side file block names its policy',
      /policyId: pol \? pol\.id : null/.test(CONTENT_SRC));
    check('admin: enforcement re-indexed on write',
      /function setPolicy[\s\S]{0,900}indexPolicies\(remote\.list\)/.test(policy));

    const panelSrc = fs.readFileSync(path.join(ROOT, 'panel.js'), 'utf8');

    // ---- per-policy action editing ----
    check('admin: the action is editable, not just the on/off state',
      /setPolicyAction/.test(policy) && /actionSelectHtml/.test(panelSrc) &&
      /wireActions/.test(panelSrc));
    // redact/replace on a file policy silently stops it blocking, so those
    // options must not be offered there.
    check('admin: file policies do not offer redact/replace',
      /FILE_DETECTORS/.test(panelSrc) &&
      /isFilePolicy\(pol\)\s*\n?\s*\?\s*\['block', 'warn', 'allow'\]/.test(panelSrc));
    // A <select> inside a clickable row opens the detail view behind itself.
    check('admin: the dropdown does not open the row detail',
      /data-act[\s\S]{0,400}stopPropagation/.test(panelSrc));

    // ---- every action is recorded and shown ----
    check('history: every action classifies distinctly',
      /'replacement'/.test(policy) && /Replaced and sent/.test(policy) &&
      /Allowed by policy/.test(policy));
    check('history: the replacement type has a tag',
      /e\.type === 'replacement'/.test(panelSrc) && /\.tag\.replace/.test(panelSrc));
    check('history: findings carry their own action',
      /i\.action \? /.test(panelSrc));
    // "sensitive data removed" is wrong when the value was replaced, and the
    // user is about to press Enter on the result.
    check('status: names the action taken, not just the finding',
      /const VERB = \{/.test(CONTENT_SRC) && /function describeItems/.test(CONTENT_SRC) &&
      /replaced with a placeholder/.test(CONTENT_SRC));
    check('status: says something when an edited prompt is sent',
      /sentNote = `Sent — \$\{what\}`/.test(CONTENT_SRC) && /statusDone\(sentNote, 'warn'\)/.test(CONTENT_SRC));

    // The typing and paste scans have no submit gate waiting on them. Their
    // verdict arrives as a REDACT_TEXT message, and the handler used to edit
    // the prompt and return — no history entry, no status, no badge. An edit
    // the user is never told about is the worst version of this feature.
    check('out-of-band edits are recorded',
      /function reportOutOfBandEdit/.test(CONTENT_SRC) &&
      /if \(changed\) reportOutOfBandEdit\(msg\)/.test(CONTENT_SRC));
    check('out-of-band edits report a status',
      /reportOutOfBandEdit[\s\S]{0,2400}statusAlert/.test(CONTENT_SRC));
    // Without per-match detail on the message the entry cannot name the policy
    // or the action, only that "something" happened.
    check('the redact message carries per-match detail',
      /action: 'REDACT_TEXT'[\s\S]{0,300}matches: detailed/.test(bg) &&
      /policyId: m\.policyId, policyName: m\.policyName, action: m\.action/.test(bg));
    // Recorded as input-idle/paste, not submit — otherwise history claims the
    // prompt was sent when it is still sitting in the composer.
    check('out-of-band entries are not marked sent',
      /reportOutOfBandEdit[\s\S]{0,2400}sent: false/.test(CONTENT_SRC));
  }

  // ===== block leaves the prompt as typed (K-9) ============================
  // The worker echoes every dangerous scan as REDACT_TEXT, and the host's
  // removedValues include block values. Stripping them let a second Enter send
  // the rest of a blocked prompt. Block holds; only redact values are removed.
  {
    const deliver = (env, msg) => new Promise((resolve) => {
      const fns = env.state.runtimeListeners;
      if (!fns.length) return resolve(null);
      for (const fn of fns) fn(msg, {}, resolve);
    });
    const typed = 'card 4111 1111 1111 1111 exp 12/29 and PAN ABCPE1234F';
    const env = makeEnv({ initialText: typed });
    await wait(30);
    const res = await deliver(env, {
      action: 'REDACT_TEXT', event: 'input-idle',
      removedValues: ['4111 1111 1111 1111', 'ABCPE1234F'], replacements: [],
      matches: [
        { pattern: 'Visa', value: '4111 1111 1111 1111', action: 'block', source: 'regex' },
        { pattern: 'PAN', value: 'ABCPE1234F', action: 'redact', source: 'regex' },
      ],
    });
    await wait(50);
    check('K-9: the page listens for REDACT_TEXT', env.state.runtimeListeners.length > 0);
    check('K-9: a block value stays in the composer',
      env.getText().includes('4111 1111 1111 1111'), JSON.stringify(env.getText()));
    check('K-9: a redact value in the same scan is still removed',
      !env.getText().includes('ABCPE1234F'), JSON.stringify(env.getText()));
    check('K-9: the handler answered', res && res.success === true, JSON.stringify(res));

    const env2 = makeEnv({ initialText: 'card 4111 1111 1111 1111 exp 12/29' });
    await wait(30);
    await deliver(env2, {
      action: 'REDACT_TEXT', event: 'submit',
      removedValues: ['4111 1111 1111 1111'], replacements: [],
      matches: [{ pattern: 'Visa', value: '4111 1111 1111 1111', action: 'block', source: 'regex' }],
    });
    await wait(50);
    check('K-9: a block-only scan leaves the prompt exactly as typed',
      env2.getText() === 'card 4111 1111 1111 1111 exp 12/29', JSON.stringify(env2.getText()));
  }

  // ===== user override (Option A) =========================================
  // The admin sets per policy whether a user may keep a masked original
  // (never | justify | allow); the user decides per value on the review card.
  {
    const m = (pattern, value, action, replacement) => ({ pattern, value, action, replacement });
    const textHit = (...matches) => ({
      ok: true, kind: 'text', danger: true,
      matches,
      matchedPatterns: [...new Set(matches.map((x) => x.pattern))],
      removedValues: matches.filter((x) => !x.replacement).map((x) => x.value),
      replacements: matches.filter((x) => x.replacement).map((x) => ({ value: x.value, with: x.replacement })),
    });
    const lastSubmit = (env) => env.state.posted.filter((e) => e && e.event === 'submit').pop();

    // allow: one click keeps a replaced name and the next Enter sends it.
    {
      const env = makeEnv({
        initialText: 'email Ravi Kumar the notes',
        verdict: textHit(m('PersonName', 'Ravi Kumar', 'replace', '[PERSONNAME_ab12cd]')),
      });
      const R = env.sandbox.AIDLP_REVIEW;
      env.fire('keydown', { key: 'Enter' });
      await wait(400);
      check('override: a replaced name holds the send', env.state.sendClicks === 0,
        `clicks=${env.state.sendClicks}`);
      check('override: placeholder is in the composer', env.getText().includes('[PERSONNAME_ab12cd]'),
        JSON.stringify(env.getText()));
      const p = R.pending();
      check('override: the held value is offered with the policy\'s setting',
        p.length === 1 && p[0].override === 'allow' && p[0].action === 'replace' && !p[0].kept,
        JSON.stringify(p));

      const res = R.keep('Ravi Kumar');
      check('override: keeping an allow value restores it in place',
        res.ok && res.restored && env.getText() === 'email Ravi Kumar the notes',
        `${JSON.stringify(res)} ${JSON.stringify(env.getText())}`);

      env.fire('keydown', { key: 'Enter' });
      await wait(400);
      check('override: the next Enter sends the kept original', env.state.sendClicks === 1,
        `clicks=${env.state.sendClicks} text=${JSON.stringify(env.getText())}`);
      const entry = lastSubmit(env);
      const item = entry && (entry.items || []).find((i) => i.overridden);
      check('override: history records the kept category as overridden',
        !!item && item.category === 'PersonName' && entry.type === 'override' && entry.sent === true,
        JSON.stringify(entry));
      check('override: history never holds the kept value',
        !JSON.stringify(env.state.posted).includes('Ravi Kumar'));
      check('override: approvals are cleared once the prompt is sent',
        R.approvedCount() === 0 && R.pending().length === 0);
    }

    // justify: a reason is required, and a REMOVED value is rebuilt in place.
    {
      const env = makeEnv({
        initialText: 'my PAN is ABCPD1234E for the form',
        verdict: textHit(m('PAN', 'ABCPD1234E', 'redact')),
      });
      const R = env.sandbox.AIDLP_REVIEW;
      env.fire('keydown', { key: 'Enter' });
      await wait(400);
      check('override: a redacted PAN is stripped and held',
        env.state.sendClicks === 0 && !env.getText().includes('ABCPD1234E'), JSON.stringify(env.getText()));
      const p = R.pending();
      check('override: PAN needs a reason by default', p.length === 1 && p[0].override === 'justify',
        JSON.stringify(p));
      const refused = R.keep('ABCPD1234E', '');
      check('override: justify without a reason is refused',
        !refused.ok && /reason/.test(refused.error || '') && R.approvedCount() === 0, JSON.stringify(refused));
      const res = R.keep('ABCPD1234E', 'KYC form needs it');
      check('override: with a reason, the removed value is put back where it was',
        res.ok && res.restored && env.getText() === 'my PAN is ABCPD1234E for the form',
        `${JSON.stringify(res)} ${JSON.stringify(env.getText())}`);
      env.fire('keydown', { key: 'Enter' });
      await wait(400);
      check('override: justified original is sent', env.state.sendClicks === 1, `clicks=${env.state.sendClicks}`);
      const item = ((lastSubmit(env) || {}).items || []).find((i) => i.overridden);
      check('override: the reason is recorded with the override',
        !!item && (item.reasons || []).includes('KYC form needs it'), JSON.stringify(item));
    }

    // Enter pressed straight after typing: the worker's REDACT_TEXT cleans the
    // box before the gate has its verdict. Keep must still restore the original.
    for (const [label, after] of [
      ['as edited', (t) => t],
      ['with the space turned into nbsp', (t) => t.replace(/ $/, '\u00a0')],
    ]) {
      const typed = 'my PAN is ABCPD1234E';
      const env = makeEnv({
        initialText: typed, respondDelay: 100,
        verdict: textHit(m('PAN', 'ABCPD1234E', 'redact')),
      });
      await wait(30);
      env.fire('keydown', { key: 'Enter' });
      await wait(20);
      for (const fn of env.state.runtimeListeners) {
        fn({
          action: 'REDACT_TEXT', event: 'submit', removedValues: ['ABCPD1234E'], replacements: [],
          matches: [{ pattern: 'PAN', value: 'ABCPD1234E', action: 'redact', source: 'regex' }],
        }, {}, () => {});
      }
      env.setText(after(env.getText()));
      check(`override: the box is cleaned before the verdict (${label})`,
        !env.getText().includes('ABCPD1234E'), JSON.stringify(env.getText()));
      await wait(2000);
      const res = env.sandbox.AIDLP_REVIEW.keep('ABCPD1234E', 'KYC form needs it');
      check(`override: instant Enter still restores a kept original (${label})`,
        res.ok && res.restored && env.getText() === typed,
        `${JSON.stringify(res)} ${JSON.stringify(env.getText())}`);
      check(`override: nothing was sent before the user kept it (${label})`, env.state.sendClicks === 0);
    }

    // claude.ai's editor: a kept value goes back on its own line, once, and the
    // other lines are left alone, including when two lines look the same.
    for (const [label, typed] of [
      ['one line', 'my PAN is ABCPD1234E'],
      ['several lines', 'first line\n\nmy PAN is ABCPD1234E for the form\n\nlast line'],
      ['lines alike once edited', 'PAN \n\nPAN ABCPD1234E\n\nPAN '],
      ['a line holding only the value', 'ABCPD1234E'],
    ]) {
      const env = makeEnv({
        initialText: typed, editorQuirk: 'richText',
        verdict: textHit(m('PAN', 'ABCPD1234E', 'redact')),
      });
      env.fire('keydown', { key: 'Enter' });
      await wait(400);
      const cleaned = env.getText();
      const res = env.sandbox.AIDLP_REVIEW.keep('ABCPD1234E', 'KYC form needs it');
      check(`override: a rich text editor gets the kept value back in place (${label})`,
        !cleaned.includes('ABCPD1234E') && res.restored && env.getText() === typed,
        `${JSON.stringify(cleaned)} -> ${JSON.stringify(env.getText())}`);
    }

    for (const typed of ['email Ravi Kumar the notes', 'to:\n\nRavi Kumar\n\nthanks']) {
      const env = makeEnv({
        initialText: typed, editorQuirk: 'richText',
        verdict: textHit(m('PersonName', 'Ravi Kumar', 'replace', '[PERSONNAME_ab12cd]')),
      });
      env.fire('keydown', { key: 'Enter' });
      await wait(400);
      check('override: a rich text editor gets the placeholder in place of the name',
        env.getText() === typed.replace('Ravi Kumar', '[PERSONNAME_ab12cd]'), JSON.stringify(env.getText()));
      const res = env.sandbox.AIDLP_REVIEW.keep('Ravi Kumar');
      check('override: ...and the kept name back in place of the placeholder',
        res.restored && env.getText() === typed, JSON.stringify(env.getText()));
    }

    // A review belongs to one prompt. When that prompt is deleted, replaced or
    // left behind, the card and any approval go with it, unsent or not.
    {
      const NAME = 'Ravi Kumar';
      const MASK = '[PERSONNAME_ab12cd]';
      const named = textHit(m('PersonName', NAME, 'replace', MASK));
      const clean = { ok: true, kind: 'text', danger: false };
      const cardOpen = (env) => {
        const card = env.sandbox.document.getElementById('__aidlp_review__');
        return !!card && card.style.display === 'block';
      };
      const heldEnv = async (initialText, keep, hit = named, value = NAME) => {
        const env = makeEnv({
          initialText,
          byKind: { text: { verdict: (p) => (p.text.includes(value) ? hit : clean), delay: 0 } },
        });
        env.fire('keydown', { key: 'Enter' });
        await wait(300);
        const opened = cardOpen(env);
        if (keep) env.sandbox.AIDLP_REVIEW.keep(value, 'a test reason');
        await wait(250);                               // past our own-edit window
        return { env, R: env.sandbox.AIDLP_REVIEW, opened };
      };
      const ended = ({ env, R }) => !cardOpen(env) && !R.pending().length && !R.approvedCount();
      const typed = 'email Ravi Kumar the notes';

      // claude.ai's editor handles Delete itself, so the page may fire no input.
      for (const fires of [true, false]) {
        const t = await heldEnv(typed, true);
        t.env.setText('\n');
        if (fires) t.env.fire('input');
        else await wait(400);
        check(`review: deleting the prompt closes the card and drops approvals (input event: ${fires})`,
          t.opened && ended(t), `opened=${t.opened} open=${cardOpen(t.env)} approvals=${t.R.approvedCount()}`);

        t.env.setText('salary review for Ravi Kumar');
        t.env.fire('input');
        t.env.fire('keydown', { key: 'Enter' });
        await wait(300);
        check(`review: a kept name is masked again in the next prompt (input event: ${fires})`,
          t.env.state.sendClicks === 0 && t.env.getText() === `salary review for ${MASK}`,
          `clicks=${t.env.state.sendClicks} ${JSON.stringify(t.env.getText())}`);
      }

      // Select all, paste another prompt, Enter: the box is never empty, and no
      // timer has had time to run.
      {
        const t = await heldEnv(typed, true);
        t.env.setText('salary review for Ravi Kumar');
        t.env.fire('keydown', { key: 'Enter' });
        await wait(300);
        check('review: an approval does not carry into a prompt pasted over the old one',
          t.env.state.sendClicks === 0 && t.env.getText() === `salary review for ${MASK}`,
          `clicks=${t.env.state.sendClicks} ${JSON.stringify(t.env.getText())}`);
      }
      {
        const t = await heldEnv(typed, false);
        t.env.setText('what is the capital of France');
        t.env.fire('input');
        check('review: the card closes when another prompt takes its place', t.opened && ended(t));
      }

      // The site changes page without a reload; the box and its text stay.
      {
        const t = await heldEnv(typed, true);
        t.env.sandbox.location.pathname = '/projects';
        await wait(400);
        check('review: changing page closes the card and drops approvals', t.opened && ended(t));
      }

      // Editing the same prompt is not discarding it.
      {
        const t = await heldEnv(typed, false);
        for (const text of [`please email ${MASK} the notes`, `please email ${MASK} the notes by Friday`]) {
          t.env.setText(text);
          t.env.fire('input');
        }
        await wait(400);
        check('review: the card stays open while the same prompt is edited',
          cardOpen(t.env) && t.R.pending().length === 1);
        const res = t.R.keep(NAME, 'a test reason');
        await wait(250);
        check('review: ...and the original can still be put back',
          res.restored && t.env.getText() === 'please email Ravi Kumar the notes by Friday',
          JSON.stringify(t.env.getText()));
        t.env.setText('please email Ravi Kumar the notes by Friday, thanks');
        t.env.fire('input');
        t.env.fire('keydown', { key: 'Enter' });
        await wait(300);
        check('review: ...and it is sent after another edit', t.env.state.sendClicks === 1,
          `clicks=${t.env.state.sendClicks}`);
      }

      // Removing the only thing in the box empties it. That was our edit.
      {
        const pan = textHit(m('PAN', 'ABCPD1234E', 'redact'));
        const t = await heldEnv('ABCPD1234E', false, pan, 'ABCPD1234E');
        await wait(400);
        check('review: a box our own edit emptied keeps its card',
          cardOpen(t.env) && t.env.getText() === '', JSON.stringify(t.env.getText()));
        t.env.setText('what is the capital of France');
        t.env.fire('input');
        check('review: ...until something else is typed', ended(t));
      }

      // Cleared while the scan was still running: there is nothing to review.
      {
        const env = makeEnv({ initialText: typed, respondDelay: 100, verdict: named });
        env.fire('keydown', { key: 'Enter' });
        env.setText('');
        await wait(400);
        check('review: no card for a prompt deleted during its scan',
          !cardOpen(env) && !env.sandbox.AIDLP_REVIEW.pending().length && env.state.sendClicks === 0);
      }
    }

    // never: a final policy cannot be overridden, and the card offers nothing.
    {
      const env = makeEnv({
        initialText: 'aadhaar 2345 6789 0123 please',
        verdict: textHit(m('Aadhar', '2345 6789 0123', 'block')),
      });
      const R = env.sandbox.AIDLP_REVIEW;
      env.fire('keydown', { key: 'Enter' });
      await wait(400);
      const res = R.keep('2345 6789 0123', 'I really need to');
      check('override: a never policy refuses to keep the original',
        !res.ok && R.approvedCount() === 0, JSON.stringify(res));
      env.fire('keydown', { key: 'Enter' });
      await wait(400);
      check('override: a never-policy value still blocks the send', env.state.sendClicks === 0,
        `clicks=${env.state.sendClicks}`);
    }

    // One value matched by an allow detector AND a final one stays final.
    {
      const env = makeEnv({
        initialText: 'ref 2345 6789 0123 ok',
        verdict: textHit(m('PersonName', '2345 6789 0123', 'replace', '[PERSONNAME_000001]'),
                         m('Aadhar', '2345 6789 0123', 'block')),
      });
      const R = env.sandbox.AIDLP_REVIEW;
      env.fire('keydown', { key: 'Enter' });
      await wait(400);
      const p = R.pending();
      check('override: a value two detectors matched gets the stricter setting',
        p.length === 1 && p[0].override === 'never', JSON.stringify(p));
      check('override: the stricter setting is enforced, not just shown',
        !R.keep('2345 6789 0123').ok);
    }

    // The backend's `override` field beats the built-in default.
    {
      const env = makeEnv({
        initialText: 'email Ravi Kumar the notes',
        verdict: textHit(m('PersonName', 'Ravi Kumar', 'replace', '[PERSONNAME_ab12cd]')),
        policiesResponse: { ok: true, version: 4, policies: [
          { id: 'pol-llm', name: 'People', category: 'Personal data', status: 'active',
            action: 'replace', override: 'never', detectors: ['PersonName'] }] },
      });
      await env.sandbox.AIDLP_POLICY.refreshPolicies();
      check('override: backend override field wins over the default',
        env.sandbox.AIDLP_POLICY.overrideFor('PersonName') === 'never');
      check('override: an unknown detector cannot be overridden',
        env.sandbox.AIDLP_POLICY.overrideFor('SomethingNew') === 'never');
    }

    // Static wiring: approvals must not be undone by the typing scan, and
    // events from our own card are not the user's prompt.
    // 800, not 400: the handler first returns early for a held paste's echo,
    // which pushed the filter past the old window without changing it.
    check('override: typing-scan edits skip approved values',
      /REDACT_TEXT[\s\S]{0,1400}filter\(\(x\) => !approved\.has\(x\.value\)/.test(CONTENT_SRC));
    check('override: review-card events are ignored by every handler',
      (CONTENT_SRC.match(/if \(fromReview\(e\)\) return;/g) || []).length >= 5);
    check('override: the review card never uses innerHTML (Trusted Types)',
      !/function renderReview[\s\S]{0,4000}innerHTML/.test(CONTENT_SRC));
  }

  // ===== long paste: held, scanned, handed back cleaned ==================
  // Claude turns a paste of ~4,000+ characters into an attachment, so it never
  // reaches the box and neither the typing scan nor the submit gate saw it.
  // The fix scans the clipboard text itself before the page gets it.
  {
    const EMAIL = 'long.paste@example.org';
    const filler = 'lorem ipsum dolor sit amet. '.repeat(100);         // 2,800 chars
    const LONG = `Contact ${EMAIL}\n${filler}`;
    const emailHit = (p) => (p.text.includes(EMAIL)
      ? { ok: true, kind: 'text', danger: true, removedValues: [EMAIL],
          matches: [{ pattern: 'EMAIL', value: EMAIL, action: 'redact', source: 'regex' }] }
      : { ok: true, kind: 'text', danger: false });
    const pasteOf = (text) => ({ clipboardData: { items: [], files: [], getData: (t) => (t === 'text/plain' ? text : '') } });
    const pasteHoldScans = (s) => textScans(s).filter((p) => p.event === 'paste-hold');

    // Sensitive long paste: the page never sees the original, gets a clean copy.
    {
      const env = makeEnv({ verdict: emailHit, respondDelay: 40 });
      await wait(30);                                  // policy loaded
      env.addPageListener('paste');
      env.fire('paste', pasteOf(LONG));
      check('long paste: held from the page', env.state.prevented === 1 && env.state.pageEvents.length === 0,
        `prevented=${env.state.prevented} page=${env.state.pageEvents.join(',')}`);
      check('long paste: the clipboard text itself is scanned',
        pasteHoldScans(env.state).length === 1 && pasteHoldScans(env.state)[0].text === LONG);
      check('long paste: nothing inserted before the verdict', env.getText() === '');
      await wait(200);
      check('long paste: a cleaned copy is handed back',
        env.getText().includes('lorem ipsum') && !env.getText().includes(EMAIL),
        JSON.stringify(env.getText().slice(0, 60)));
      check('long paste: handed back as a paste, so the site treats it as one',
        env.state.replayed.some((r) => r.type === 'paste'));
      const h = historyOf(env)[0];
      check('long paste: recorded as a paste, not sent',
        h && h.event === 'paste' && h.action === 'redact' && h.sent === false,
        JSON.stringify(h && { event: h.event, action: h.action, sent: h.sent }));
    }

    // Clean long paste goes in untouched and leaves no history.
    {
      const env = makeEnv({ verdict: { ok: true, kind: 'text', danger: false } });
      await wait(30);
      env.fire('paste', pasteOf(filler));
      await wait(100);
      check('long paste: clean text goes in unchanged', env.getText() === filler);
      check('long paste: clean text leaves no history', historyOf(env).length === 0);
    }

    // A block finding means the paste does not go in at all.
    {
      const AADHAAR = '2345 6789 0123';
      const env = makeEnv({
        verdict: { ok: true, kind: 'text', danger: true, removedValues: [AADHAAR],
                   matches: [{ pattern: 'Aadhar', value: AADHAAR, action: 'block', source: 'regex' }] },
      });
      await wait(30);
      env.fire('paste', pasteOf(`id ${AADHAAR}\n${filler}`));
      await wait(100);
      check('long paste: a blocked finding keeps the whole paste out', env.getText() === '',
        JSON.stringify(env.getText().slice(0, 40)));
      const h = historyOf(env)[0];
      check('long paste: block is recorded', h && h.event === 'paste' && h.action === 'block');
    }

    // Short pastes keep the old path: straight into the box, scanned after.
    {
      const env = makeEnv({ verdict: emailHit });
      await wait(30);
      env.fire('paste', pasteOf(`hi ${EMAIL}`));
      check('short paste: not held', env.state.prevented === 0);
      check('short paste: no paste-hold scan', pasteHoldScans(env.state).length === 0);
    }

    // Protection off: no hold.
    {
      const env = makeEnv({ policy: { enabled: false }, verdict: emailHit });
      await wait(30);
      env.fire('paste', pasteOf(LONG));
      check('long paste: protection off means no hold', env.state.prevented === 0);
    }

    // Enter while the paste is still being scanned, with an empty box: the
    // gate used to see "nothing to check" and let the send through. It must
    // hold, wait for the paste, and send only the cleaned text.
    {
      const env = makeEnv({ verdict: emailHit, respondDelay: 150 });
      await wait(30);
      env.fire('paste', pasteOf(LONG));
      env.fire('keydown', { key: 'Enter' });
      check('long paste + Enter: the send is held', env.state.prevented === 2 && env.state.sendClicks === 0,
        `prevented=${env.state.prevented} clicks=${env.state.sendClicks}`);
      await wait(100);
      check('long paste + Enter: not sent while the paste is scanned', env.state.sendClicks === 0);
      await wait(500);
      check('long paste + Enter: sent once the cleaned paste is in', env.state.sendClicks === 1,
        `clicks=${env.state.sendClicks}`);
      check('long paste + Enter: what went out has no email', !env.getText().includes(EMAIL));
    }

    // Scanner never answers: the hold must still end. By default the paste
    // is refused (failOpen false); with failOpen on it goes in unscanned.
    {
      const env = makeEnv({ respondDelay: Infinity, compressTime: true });
      await wait(30);
      env.fire('paste', pasteOf(filler));
      await wait(400);
      check('long paste: a dead scanner does not let the paste in by default', !env.getText().includes(filler));
    }
    {
      const env = makeEnv({ respondDelay: Infinity, compressTime: true, policy: { failOpen: true } });
      await wait(30);
      env.fire('paste', pasteOf(filler));
      await wait(400);
      check('long paste: with failOpen on, a dead scanner does not swallow the paste', env.getText() === filler);
    }

    // The background echoes a REDACT_TEXT for every dangerous scan; for a held
    // paste that would double the history entry.
    check('long paste: the REDACT_TEXT echo for a held paste is ignored',
      /msg\.event === 'paste-hold'/.test(CONTENT_SRC));
  }

  if (!/const DEBUG = false/.test(CONTENT_SRC)) {
    shipWarnings.push('DEBUG is ON in content.js — set it to false before shipping (logs prompt text)');
  }

  console.log(failures ? `\n${failures} FAILURE(S)` : '\nall checks passed');
  for (const w of shipWarnings) console.log(`SHIP CHECK  ${w}`);
  process.exit(failures ? 1 : 0);
})();
