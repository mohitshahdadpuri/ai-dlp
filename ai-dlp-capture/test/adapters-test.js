/**
 * Tests for adapters.js and the manifest's site list.
 *
 *   node test/adapters-test.js
 *
 * Each supported tool's adapter must find the real composer and Send button
 * in a fixture of the markup that tool rendered when checked live (Nov 2026,
 * the same fixtures discovery-test.js uses). The first selector that matches
 * wins, as in content.js, so a decoy earlier on the page must not.
 *
 * The site list is narrowed on purpose: hosts that were dropped must resolve
 * to no adapter, and the manifest must cover exactly the adapters' hosts.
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

function load(html, url) {
  const dom = new JSDOM(`<!doctype html><html><body>${html}</body></html>`, { url, runScripts: 'outside-only' });
  dom.window.eval(SRC('adapters.js'));
  return dom;
}

// First element hit by the first selector that matches anything.
function firstHit(doc, selectors) {
  for (const sel of selectors) {
    const el = doc.querySelector(sel);
    if (el) return el;
  }
  return null;
}

const FIXTURES = [
  {
    id: 'chatgpt', url: 'https://chatgpt.com/',
    // The "Work" UI dropped #prompt-textarea; a rename field sits outside main.
    html: `
      <input type="text" aria-label="Rename chat">
      <main>
        <form>
          <div contenteditable="true" role="textbox" aria-label="Work with ChatGPT" class="ProseMirror" id="composer"></div>
          <button type="submit" aria-label="Send" id="send"></button>
        </form>
      </main>`
  },
  {
    id: 'claude', url: 'https://claude.ai/new',
    // An artifact editor is another ProseMirror on the page, mounted first.
    html: `
      <div contenteditable="true" class="ProseMirror" aria-label="Artifact editor"></div>
      <nav><input type="text" aria-label="Search chats"></nav>
      <fieldset>
        <div contenteditable="true" role="textbox" aria-label="Write your prompt to Claude" data-testid="chat-input"
             class="tiptap ProseMirror" id="composer"><p></p></div>
        <button aria-label="Add files, connectors, and more"></button>
        <button aria-label="Send message" data-testid="chat-input-send" type="button" id="send"></button>
      </fieldset>`
  },
  {
    id: 'gemini', url: 'https://gemini.google.com/app',
    // Quill's off-screen clipboard div is also contenteditable.
    html: `
      <div class="input-area">
        <rich-textarea>
          <div class="ql-editor textarea" contenteditable="true" role="textbox" aria-label="Enter a prompt for Gemini"
               aria-multiline="true" id="composer"></div>
          <div class="ql-clipboard" contenteditable="true" tabindex="-1"></div>
        </rich-textarea>
        <button aria-label="Upload and tools"></button>
        <button aria-label="Open mode picker, currently Auto">Auto</button>
        <button class="mdc-icon-button send-button submit" id="send"></button>
      </div>`
  },
  {
    id: 'grok', url: 'https://grok.com/',
    // A hidden textarea comes before the real TipTap editor.
    html: `
      <textarea>x</textarea>
      <form>
        <div contenteditable="true" role="textbox" aria-label="Message Grok" class="tiptap ProseMirror" id="composer"></div>
        <button type="button" aria-label="Attach"></button>
        <button type="submit" id="send" aria-label="Send" data-testid="chat-submit"></button>
      </form>`
  }
];

for (const f of FIXTURES) {
  const dom = load(f.html, f.url);
  const { document } = dom.window;
  const adapter = dom.window.AIDLP_ADAPTERS.resolve(dom.window.location);
  check(`${f.id}: host resolves its adapter`, adapter && adapter.id === f.id, adapter && adapter.id);
  if (!adapter) continue;
  check(`${f.id}: marked verified`, adapter.verified === true);
  const composer = firstHit(document, adapter.composer);
  check(`${f.id}: composer selectors find the prompt box`, composer === document.getElementById('composer'),
    composer && composer.outerHTML.slice(0, 80));
  const send = firstHit(document, adapter.sendButton);
  check(`${f.id}: send selectors find Send`, send === document.getElementById('send'),
    send && send.outerHTML.slice(0, 80));
  check(`${f.id}: Send's own label is not read as Stop`,
    !adapter.stopPattern.test(send ? (send.getAttribute('aria-label') || '') : ''));
}

// ---- the narrowed site list ----------------------------------------------
{
  const dom = load('', 'https://example.com/');
  const A = dom.window.AIDLP_ADAPTERS;
  const at = (host) => A.resolve({ hostname: host });

  check('exactly four supported tools',
    JSON.stringify(A.all.map((a) => a.id)) === JSON.stringify(['chatgpt', 'gemini', 'claude', 'grok']),
    A.all.map((a) => a.id).join(','));
  for (const host of ['chat.openai.com', 'claude.com']) {
    check(`${host} still resolves (same app, second domain)`, !!at(host));
  }
  for (const host of ['copilot.microsoft.com', 'm365.cloud.microsoft', 'chat.deepseek.com', 'x.com', 'twitter.com']) {
    check(`${host}: dropped, no built-in adapter`, at(host) === null);
  }
  check('a dropped host can still be covered by the policy site list',
    !!A.generic({ host: 'm365.cloud.microsoft' }));

  const manifest = JSON.parse(SRC('manifest.json'));
  const matches = manifest.content_scripts.flatMap((cs) => cs.matches).sort();
  const hosts = A.all.flatMap((a) => a.hosts).map((h) => `https://${h}/*`).sort();
  check('manifest content scripts cover exactly the adapters\' hosts',
    JSON.stringify(matches) === JSON.stringify(hosts), matches.join(' '));

  const registration = SRC('request-registration.js');
  const backstop = JSON.parse(/const matches = (\[[^\]]*\])/.exec(registration)[1].replace(/'/g, '"'));
  check('request backstop only runs on supported hosts', backstop.every((m) => matches.includes(m)),
    backstop.join(' '));
}

if (failures) {
  console.log(`\n${failures} failed`);
  process.exit(1);
}
console.log('\nall adapter checks passed');
