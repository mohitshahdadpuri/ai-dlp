/**
 * Tests for discovery.js — finding the composer and Send button when every
 * adapter selector misses.
 *
 *   node test/discovery-test.js
 *
 * Part 1 drives discovery.js alone against page fixtures modelled on what the
 * four supported tools actually rendered (checked live in Nov 2026), plus
 * the traps it must refuse: search boxes, rename fields, "Send feedback",
 * hidden textareas, ties. Part 2 loads the REAL policy/adapters/discovery/
 * content scripts into jsdom on a page whose markup no selector matches, and
 * checks the gate still holds Enter and the Send click.
 *
 * jsdom has no layout, so every element reports a 0x0 rect (= invisible). The
 * fixtures give real-looking rects to what a user would see, via data-rect.
 */
const { JSDOM } = require('jsdom');
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..');
const SRC = (f) => fs.readFileSync(path.join(ROOT, f), 'utf8');

let failures = 0;
function check(name, cond, detail = '') {
  console.log(`${cond ? 'PASS' : 'FAIL'}  ${name}${detail ? ' — ' + detail : ''}`);
  if (!cond) failures++;
}

const VW = 1536, VH = 703;

// data-rect="x y w h" on any element gives it that box; everything else is 0x0.
function withRects(window) {
  window.innerWidth = VW;
  window.innerHeight = VH;
  window.Element.prototype.getBoundingClientRect = function () {
    const spec = this.getAttribute && this.getAttribute('data-rect');
    if (this === this.ownerDocument.body || this === this.ownerDocument.documentElement) {
      return { x: 0, y: 0, top: 0, left: 0, width: VW, height: VH, right: VW, bottom: VH };
    }
    if (!spec) return { x: 0, y: 0, top: 0, left: 0, width: 0, height: 0, right: 0, bottom: 0 };
    const [x, y, w, h] = spec.split(/\s+/).map(Number);
    return { x, y, top: y, left: x, width: w, height: h, right: x + w, bottom: y + h };
  };
}

function page(html, url = 'https://example.test/') {
  const dom = new JSDOM(`<!doctype html><html><body>${html}</body></html>`,
    { url, pretendToBeVisual: true, runScripts: 'outside-only' });
  withRects(dom.window);
  dom.window.eval(SRC('discovery.js'));
  return dom;
}

function discover(dom, label) {
  const { window } = dom;
  return window.AIDLP_DISCOVERY.create({ doc: window.document, win: window, label });
}

const $ = (dom, sel) => dom.window.document.querySelector(sel);

(async () => {
  // ===== Part 1: discovery.js on its own ==================================

  // Claude: TipTap editor in a fieldset; the sidebar has a search field.
  {
    const dom = page(`
      <nav data-rect="0 0 280 703"><input type="text" aria-label="Search chats" data-rect="10 10 250 32"></nav>
      <div id="wrap" data-rect="580 330 660 170">
        <fieldset data-rect="580 330 660 170">
          <div contenteditable="true" role="textbox" aria-label="Write your prompt to Claude" data-testid="chat-input"
               class="tiptap ProseMirror ProseMirror-focused" data-rect="600 340 620 60"><p data-placeholder="How can I help you today?"></p></div>
          <button aria-label="Add files, connectors, and more" data-rect="600 450 32 32"></button>
          <button aria-label="Send message" data-testid="chat-input-send" type="button" data-rect="1200 450 32 32"></button>
        </fieldset>
      </div>`, 'https://claude.ai/new');
    const D = discover(dom, 'Claude');
    const best = D.findComposer();
    check('claude: finds the prompt editor', best && best.el === $(dom, '[data-testid="chat-input"]'),
      best && best.reasons.join(', '));
    check('claude: the sidebar search box is not a composer', !D.isComposer($(dom, 'nav input')));
    check('claude: finds Send, not Add files',
      D.findSendButton(best.el) === $(dom, '[data-testid="chat-input-send"]'));
    check('claude: remembers it by its test id',
      dom.window.AIDLP_DISCOVERY.selectorFor(best.el) === 'div[data-testid="chat-input"]',
      dom.window.AIDLP_DISCOVERY.selectorFor(best.el));
  }

  // Grok: a hidden textarea next to the real ProseMirror box; Send is a
  // form submit with a generated id.
  {
    const dom = page(`
      <textarea>x</textarea>
      <form data-rect="390 270 760 60">
        <div contenteditable="true" role="textbox" aria-label="Message Grok" class="tiptap ProseMirror" data-rect="430 285 600 30"></div>
        <button type="button" aria-label="Attach" data-rect="400 285 30 30"></button>
        <button type="submit" id="base-ui-_r_3v_" aria-label="Send" data-testid="chat-submit" data-rect="1100 285 30 30"></button>
      </form>`, 'https://grok.com/');
    const D = discover(dom, 'Grok');
    const best = D.findComposer();
    check('grok: finds the visible editor, not the hidden textarea',
      best && best.el === $(dom, '[aria-label="Message Grok"]'));
    const send = D.findSendButton(best.el);
    check('grok: finds the submit button', send === $(dom, '[data-testid="chat-submit"]'));
    check('grok: never remembers a generated id',
      dom.window.AIDLP_DISCOVERY.selectorFor(send) === 'button[data-testid="chat-submit"]',
      dom.window.AIDLP_DISCOVERY.selectorFor(send));
  }

  // Gemini: Quill editor plus Quill's off-screen clipboard div; the send
  // button here has NO label, only the class "send-button".
  {
    const dom = page(`
      <div class="input-area" data-rect="465 320 660 100">
        <rich-textarea data-rect="480 330 560 40">
          <div class="ql-editor textarea" contenteditable="true" role="textbox" aria-label="Enter a prompt for Gemini"
               aria-multiline="true" data-rect="480 330 560 40"></div>
          <div class="ql-clipboard" contenteditable="true" tabindex="-1"></div>
        </rich-textarea>
        <button aria-label="Upload and tools" data-rect="480 380 32 32"></button>
        <button aria-label="Open mode picker, currently Auto" data-rect="930 380 80 32">Auto</button>
        <button class="mdc-icon-button send-button submit" data-rect="1080 380 32 32"></button>
      </div>`, 'https://gemini.google.com/app');
    const D = discover(dom, 'Gemini');
    const best = D.findComposer();
    check('gemini: finds the Quill editor', best && best.el === $(dom, '.ql-editor'));
    check('gemini: an unlabelled icon button with class send-button counts as Send',
      D.findSendButton(best.el) === $(dom, 'button.send-button'));
    check('gemini: the mode picker is not Send', !D.isSendButton($(dom, '[aria-label^="Open mode"]'), best.el));
  }

  // ChatGPT: the label names the tool but none of the prompt words.
  {
    const dom = page(`
      <main data-rect="290 0 1246 703">
        <form data-rect="540 260 760 110">
          <div contenteditable="true" role="textbox" aria-label="Work with ChatGPT" class="ProseMirror" data-rect="550 270 740 40"></div>
          <button type="submit" aria-label="Send" data-rect="1250 330 36 36"></button>
        </form>
      </main>`, 'https://chatgpt.com/');
    const D = discover(dom, 'ChatGPT');
    const best = D.findComposer();
    check('chatgpt: a box that names the tool is the composer', best && best.el === $(dom, '[contenteditable]'));
    check('chatgpt: finds Send', D.findSendButton(best.el) === $(dom, 'button[aria-label="Send"]'));
  }

  // Traps: only a search box and a rename field — say "not found".
  {
    const dom = page(`
      <input type="search" placeholder="Search" data-rect="600 600 400 36">
      <input type="text" aria-label="Rename chat" data-rect="600 650 400 36">
      <input type="text" placeholder="Filter projects" data-rect="600 100 400 36">`);
    const D = discover(dom, 'Claude');
    check('traps: no composer on a page of search/rename/filter fields', D.findComposer() === null);
  }

  // "Send feedback" lives on the page but outside the composer's area; inside
  // there is only Attach and a voice button. No send button is the answer.
  {
    const dom = page(`
      <button aria-label="Send feedback" data-rect="1400 650 100 30">Send feedback</button>
      <div class="composer" data-rect="500 500 700 120">
        <textarea aria-label="Message the assistant" data-rect="510 510 600 60"></textarea>
        <button aria-label="Attach file" data-rect="510 580 30 30"></button>
        <button aria-label="Voice input" data-rect="1150 580 30 30"></button>
      </div>`);
    const D = discover(dom, 'Assistant');
    const best = D.findComposer();
    check('feedback trap: still finds the composer', best && best.el === $(dom, 'textarea'));
    check('feedback trap: no Send when only Attach and Voice are beside it', D.findSendButton(best.el) === null);
    check('feedback trap: "Send feedback" is never this composer\'s Send',
      !D.isSendButton($(dom, '[aria-label="Send feedback"]'), best.el));
  }

  // A Stop button in Send's place (mid-response) is not Send.
  {
    const dom = page(`
      <form data-rect="500 500 700 120">
        <textarea aria-label="Message" data-rect="510 510 600 60"></textarea>
        <button type="submit" aria-label="Stop generating" data-rect="1150 580 30 30"></button>
      </form>`);
    const D = discover(dom, 'X');
    check('stop: a Stop button is not Send', D.findSendButton($(dom, 'textarea')) === null);
  }

  // Two equally good boxes of the same size: refuse rather than guess.
  {
    const dom = page(`
      <div data-rect="0 300 1536 200">
        <textarea aria-label="Message A" data-rect="100 400 600 60"></textarea>
        <textarea aria-label="Message B" data-rect="800 400 600 60"></textarea>
      </div>`);
    const D = discover(dom, 'X');
    check('tie: two equal candidates is "not found", not a coin toss', D.findComposer() === null);
    check('state: a tie reports "ambiguous"', D.state() === 'ambiguous', D.state());
  }

  // state() says what the LAST composer search concluded. Looking up a Send
  // button must not change it: it once set "found" from inside the Send-area
  // walk, so any Send check claimed a composer that was never found.
  {
    const dom = page(`
      <input type="search" placeholder="Search" data-rect="600 600 400 36">
      <form data-rect="500 500 700 120">
        <textarea aria-label="Notes" data-rect="510 510 600 60"></textarea>
        <button type="submit" aria-label="Send" data-rect="1150 580 30 30"></button>
      </form>`);
    const D = discover(dom, 'X');
    D.findComposer();
    const before = D.state();
    D.findSendButton(dom.window.document.querySelector('textarea'));
    check('state: a Send lookup does not change the composer verdict', D.state() === before, `${before} -> ${D.state()}`);

    const dom2 = page(`
      <input type="search" placeholder="Search chats" data-rect="600 600 400 36">`);
    const D2 = discover(dom2, 'X');
    D2.findComposer();
    D2.findSendButton(dom2.window.document.querySelector('input'));
    check('state: nothing found stays "not-found" after a Send lookup', D2.state() === 'not-found', D2.state());

    const dom3 = page(`
      <form data-rect="500 500 700 120">
        <textarea aria-label="Message the assistant" data-rect="510 510 600 60"></textarea>
        <button type="submit" aria-label="Send" data-rect="1150 580 30 30"></button>
      </form>`);
    const D3 = discover(dom3, 'Assistant');
    D3.findComposer();
    check('state: a found composer reports "found"', D3.state() === 'found', D3.state());
  }

  // A big unlabelled box low on the page, with nothing beside it that says
  // Send, could be any notes field. Size and position alone are not enough.
  {
    const dom = page(`
      <div data-rect="400 400 800 200">
        <textarea data-rect="420 420 760 120"></textarea>
        <button aria-label="Save" data-rect="1150 560 30 30"></button>
      </div>`);
    const D = discover(dom, 'X');
    check('identity: an unlabelled box with no Send is not the composer', D.findComposer() === null);
  }

  // Our own floating panel is never a composer.
  {
    const dom = page(`
      <div id="__aidlp_console__"><textarea aria-label="Type a message" data-rect="1200 500 300 100"></textarea></div>`);
    const { window } = dom;
    const D = window.AIDLP_DISCOVERY.create({
      doc: window.document, win: window, label: 'X',
      isOwnUi: (el) => !!el.closest('#__aidlp_console__')
    });
    check('own UI: the extension\'s panel is excluded', D.findComposer() === null);
  }

  // selectorFor refuses a selector that would also match something else.
  {
    const dom = page(`
      <div class="editor" aria-label="Prompt" data-rect="0 0 10 10"></div>
      <div class="editor" aria-label="Prompt" data-rect="0 0 10 10"></div>`);
    check('memory: no selector when nothing identifies the element uniquely',
      dom.window.AIDLP_DISCOVERY.selectorFor($(dom, '.editor')) === null);
  }

  // A page shape discovery did not expect must not throw.
  {
    const dom = page('<div></div>');
    const D = dom.window.AIDLP_DISCOVERY.create({
      doc: dom.window.document, win: dom.window, label: 'X',
      queryAll: () => { throw new Error('boom'); }
    });
    let threw = false;
    try { D.findComposer(); D.findSendButton({}); D.isSendButton({}, {}); } catch (_) { threw = true; }
    check('robust: discovery answers "don\'t know" instead of throwing', !threw);
  }

  // ===== Part 2: the real content scripts, selectors all missing ===========
  //
  // claude.ai's adapter names contenteditable editors and aria-labelled or
  // submit buttons; this page has a plain textarea outside any form/main and
  // a type="button" with only a test id. Every selector misses.
  {
    const dom = new JSDOM(`<!doctype html><html><body>
      <input type="text" aria-label="Search chats" id="search" data-rect="10 10 250 32">
      <div class="composer" data-rect="500 450 700 140">
        <textarea id="box" aria-label="Talk to Claude" data-rect="510 460 640 70"></textarea>
        <button id="attach" type="button" aria-label="Attach" data-rect="510 540 30 30"></button>
        <button id="go" type="button" data-testid="composer-submit" data-rect="1160 540 30 30"></button>
      </div></body></html>`, { url: 'https://claude.ai/new', pretendToBeVisual: true, runScripts: 'outside-only' });
    const { window } = dom;
    withRects(window);

    const store = {};
    const sent = [];
    window.chrome = {
      runtime: {
        lastError: null,
        sendMessage(msg, cb) {
          sent.push(msg);
          if (typeof cb !== 'function') return;
          const p = msg && msg.payload;
          setTimeout(() => cb(p && p.kind === 'text' ? { ok: true, kind: 'text', danger: false } : { ok: true }), 5);
        },
        onMessage: { addListener() {} },
        connect() { return { onMessage: { addListener() {} }, onDisconnect: { addListener() {} }, postMessage() {}, disconnect() {} }; }
      },
      storage: {
        local: {
          get(keys, cb) {
            const out = {};
            for (const k of [].concat(keys)) if (k in store) out[k] = store[k];
            setTimeout(() => cb(out), 0);
          },
          set(obj, cb) { Object.assign(store, obj); if (cb) setTimeout(cb, 0); }
        },
        onChanged: { addListener() {} }
      }
    };
    window.eval(SRC('policy.js'));
    window.eval(SRC('adapters.js'));
    window.eval(SRC('discovery.js'));
    window.eval(SRC('content.js'));
    await new Promise((r) => setTimeout(r, 50));

    const doc = window.document;
    const box = doc.getElementById('box');
    const go = doc.getElementById('go');
    let pageClicks = 0;
    go.addEventListener('click', () => { pageClicks++; });

    // The adapter really does miss: none of claude's selectors match.
    const adapter = window.AIDLP_ADAPTERS.resolve(window.location);
    check('setup: no claude.ai selector matches this page',
      !adapter.composer.some((s) => doc.querySelector(s)) && !adapter.sendButton.some((s) => doc.querySelector(s)));

    box.focus();
    box.value = 'hello there';
    box.dispatchEvent(new window.Event('input', { bubbles: true }));

    const enter = new window.KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true });
    box.dispatchEvent(enter);
    check('gate: Enter in the discovered box is held', enter.defaultPrevented);
    await new Promise((r) => setTimeout(r, 200));
    check('gate: replayed on the discovered Send button', pageClicks === 1, `clicks=${pageClicks}`);
    check('gate: the prompt was scanned', sent.some((m) => m && m.payload && m.payload.kind === 'text' && m.payload.text === 'hello there'));

    // A real click on the discovered Send is gated too.
    pageClicks = 0;
    const click = new window.MouseEvent('click', { bubbles: true, cancelable: true, composed: true });
    go.dispatchEvent(click);
    check('gate: a click on the discovered Send is held', click.defaultPrevented && pageClicks === 0,
      `prevented=${click.defaultPrevented} clicks=${pageClicks}`);
    await new Promise((r) => setTimeout(r, 200));
    check('gate: then replayed once', pageClicks === 1, `clicks=${pageClicks}`);

    // Attach is not Send: its click goes straight through.
    const attachClick = new window.MouseEvent('click', { bubbles: true, cancelable: true, composed: true });
    doc.getElementById('attach').dispatchEvent(attachClick);
    check('gate: Attach is not mistaken for Send', !attachClick.defaultPrevented);

    // Enter in the search box is left alone.
    const search = doc.getElementById('search');
    search.focus();
    search.value = 'old chat';
    const searchEnter = new window.KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true });
    search.dispatchEvent(searchEnter);
    check('gate: Enter in the search box is not gated', !searchEnter.defaultPrevented);

    // What was found is remembered for this host.
    await new Promise((r) => setTimeout(r, 50));
    const mem = store.aidlp_discovered && store.aidlp_discovered['claude.ai'];
    check('memory: the composer selector is stored for the host',
      mem && mem.composer === '#box', JSON.stringify(mem));
    check('memory: the Send selector is stored for the host',
      mem && mem.sendButton === 'button[data-testid="composer-submit"]', JSON.stringify(mem));

    window.close();
  }

  // A remembered selector from an earlier visit is used before scoring, and a
  // policy entry can extend a built-in adapter's selectors.
  {
    const dom = new JSDOM(`<!doctype html><html><body>
      <div data-rect="500 450 700 140"><textarea id="box2" class="prompt-box" data-rect="510 460 640 70"></textarea>
      <button id="go2" type="button" class="primary" data-rect="1160 540 30 30"></button></div></body></html>`,
    { url: 'https://claude.ai/new', pretendToBeVisual: true, runScripts: 'outside-only' });
    const { window } = dom;
    withRects(window);
    const store = {
      // The textarea has no prompt-like label at all, so discovery alone would
      // score it low; the policy names it, and names the unlabelled button.
      aidlp_policy: { sites: [{ host: 'claude.ai', composer: ['#box2'], sendButton: ['#go2'] }] }
    };
    window.chrome = {
      runtime: {
        lastError: null,
        sendMessage(msg, cb) { if (typeof cb === 'function') setTimeout(() => cb({ ok: true, kind: 'text', danger: false }), 5); },
        onMessage: { addListener() {} },
        connect() { return { onMessage: { addListener() {} }, onDisconnect: { addListener() {} }, postMessage() {}, disconnect() {} }; }
      },
      storage: {
        local: {
          get(keys, cb) { const out = {}; for (const k of [].concat(keys)) if (k in store) out[k] = store[k]; setTimeout(() => cb(out), 0); },
          set(obj, cb) { Object.assign(store, obj); if (cb) setTimeout(cb, 0); }
        },
        onChanged: { addListener() {} }
      }
    };
    window.eval(SRC('policy.js'));
    window.eval(SRC('adapters.js'));
    window.eval(SRC('discovery.js'));
    window.eval(SRC('content.js'));
    await new Promise((r) => setTimeout(r, 50));

    const box = window.document.getElementById('box2');
    let clicks = 0;
    window.document.getElementById('go2').addEventListener('click', () => { clicks++; });
    box.focus();
    box.value = 'from policy';
    const enter = new window.KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true });
    box.dispatchEvent(enter);
    check('policy override: a built-in tool picks up selectors from its policy entry', enter.defaultPrevented);
    await new Promise((r) => setTimeout(r, 200));
    check('policy override: replays on the policy-named Send button', clicks === 1, `clicks=${clicks}`);
    window.close();
  }

  console.log(failures ? `\n${failures} FAILURE(S)` : '\nall checks passed');
  process.exit(failures ? 1 : 0);
})();
