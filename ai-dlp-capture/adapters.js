/**
 * Per-site adapters — the ONLY place site-specific knowledge lives.
 * ---------------------------------------------------------------------------
 * Loaded before content.js (see manifest "js" order). MV3 content scripts are
 * not ES modules, but every file in the same content_script entry shares one
 * isolated-world scope, so a global is the simplest contract.
 *
 * Adding a tool = one entry here + its origins in manifest.json.
 *
 * Selector lists are tried IN ORDER and the first hit wins. That ordering
 * matters: a specific id must come before a generic `div[contenteditable]`,
 * otherwise a different editable region on the page (ChatGPT's Canvas, a rename
 * field, a search box) can be matched instead of the real composer.
 *
 * !! VERIFY BEFORE TRUSTING !!
 * Only the ChatGPT entry has been exercised against a live site. Gemini,
 * Copilot, Claude, DeepSeek and Grok are best-effort starting points: these
 * vendors change their DOM often, and each entry needs confirming in a real
 * browser. That is exactly
 * what the capability probe in content.js is for — it reports OK / DEGRADED /
 * FAILED per page so a wrong selector is loud instead of silent.
 */
(() => {
  'use strict';

  // Last-resort composer descriptions, appended to every adapter. If a vendor
  // renames its specific hooks these keep capture alive instead of failing
  // silently. Scoped to a form / role=textbox on purpose: a bare
  // `[contenteditable]` would happily match an unrelated editable region (a
  // document canvas, a rename field) and we would capture the wrong box.
  const GENERIC_COMPOSER = [
    'form div[contenteditable="true"]',
    'form textarea',
    'div[contenteditable="true"][role="textbox"]',
    '[role="textbox"][contenteditable="true"]',
    'main div[contenteditable="true"]',
    'main textarea'
  ];

  // sendButton lists get no generic tail appended the way composer does, so a
  // policy-added site that does not name one needs a usable default here.
  const GENERIC_SEND = [
    'button[aria-label*="Send" i]',
    'button[aria-label*="Submit" i]',
    'button[title*="Send" i]',
    'form button[type="submit"]',
    'button[type="submit"]'
  ];

  const ADAPTERS = [
    {
      id: 'chatgpt',
      label: 'ChatGPT',
      hosts: ['chatgpt.com', 'chat.openai.com'],
      // ProseMirror contenteditable. #prompt-textarea first so Canvas can't win.
      composer: ['#prompt-textarea', 'main div[contenteditable="true"]', 'main textarea'],
      sendButton: ['[data-testid="send-button"]', 'button[aria-label*="Send" i]', 'form button[type="submit"]'],
      // Same button becomes "Stop generating" mid-response; never treat that as a submit.
      stopPattern: /stop/i,
      // Used only when a file slips through and has to be pulled back out of
      // the composer — the upload gate should normally prevent that.
      attachmentCard: ['[data-testid="file-attachment"]', '[role="group"][aria-label]', '.file-title[aria-label]'],
      verified: true
    },
    {
      id: 'gemini',
      label: 'Gemini',
      hosts: ['gemini.google.com'],
      // Quill editor inside an Angular <rich-textarea>. Angular uses emulated
      // encapsulation (no shadow DOM), so plain queries should reach it.
      composer: [
        'rich-textarea div.ql-editor[contenteditable="true"]',
        'div.ql-editor[contenteditable="true"]',
        'rich-textarea div[contenteditable="true"]',
        'rich-textarea [contenteditable="true"]',
        '[aria-label*="Ask Gemini" i]',
        'div[contenteditable="true"][aria-multiline="true"]'
      ],
      sendButton: ['button.send-button', 'button[aria-label*="Send" i]', 'button[mattooltip*="Send" i]'],
      stopPattern: /stop/i,
      verified: false
    },
    {
      id: 'copilot',
      label: 'Microsoft Copilot',
      hosts: ['copilot.microsoft.com', 'm365.cloud.microsoft'],
      // Highest shadow-DOM risk of the four: the older Bing-era UI used <cib-*>
      // web components with shadow roots. content.js traversal is shadow-safe,
      // but confirm the probe reports OK here first.
      composer: ['textarea#userInput', 'textarea[placeholder]', 'div[contenteditable="true"]', 'textarea'],
      sendButton: ['button[aria-label*="Submit" i]', 'button[title*="Submit" i]', 'button[aria-label*="Send" i]', 'button[type="submit"]'],
      stopPattern: /stop/i,
      verified: false
    },
    {
      id: 'claude',
      label: 'Claude',
      // claude.ai is the product; claude.com serves the same app on Anthropic's
      // newer domain. console.anthropic.com is deliberately NOT here — the
      // Workbench is a different editor and would need its own entry rather
      // than quietly inheriting selectors that do not fit it.
      hosts: ['claude.ai', 'claude.com'],
      // ProseMirror, like ChatGPT. The aria-label goes first because the page
      // mounts other ProseMirror instances (artifact and project editors), and
      // a bare `.ProseMirror` would race them for the match.
      composer: [
        'div[contenteditable="true"][aria-label*="prompt to Claude" i]',
        'fieldset div[contenteditable="true"].ProseMirror',
        'div[contenteditable="true"].ProseMirror',
        'div.ProseMirror[contenteditable="true"][translate="no"]'
      ],
      // No generic fallbacks are appended to this list (unlike composer), so it
      // has to carry its own.
      sendButton: [
        'button[aria-label*="Send message" i]',
        'button[aria-label*="Send" i]',
        'form button[type="submit"]',
        'button[type="submit"]'
      ],
      // The same button becomes "Stop response" while Claude is answering.
      stopPattern: /stop/i,
      attachmentCard: ['[data-testid="file-thumbnail"]'],
      verified: false
    },
    {
      id: 'deepseek',
      label: 'DeepSeek',
      // Only the app host. deepseek.com on its own is the marketing site, and
      // hostMatches() treats a bare domain as "this and every subdomain", so
      // listing it would load the content script on pages with no composer and
      // leave a NOT PROTECTING warning in the console on every visit.
      hosts: ['chat.deepseek.com'],
      composer: [
        'textarea#chat-input',
        '#chat-input',
        'textarea[placeholder*="DeepSeek" i]',
        'form textarea'
      ],
      // No generic fallbacks are appended to this list (unlike composer), so it
      // carries its own. Deliberately no bare div[role="button"]: DeepSeek uses
      // obfuscated class names and that would match unrelated controls, which
      // means cancelling clicks the user meant for something else.
      sendButton: [
        'button[aria-label*="Send" i]',
        'div[role="button"][aria-label*="Send" i]',
        'form button[type="submit"]',
        'button[type="submit"]'
      ],
      stopPattern: /stop/i,
      verified: false
    },
    {
      id: 'grok',
      label: 'Grok',
      hosts: ['grok.com', 'x.com', 'twitter.com'],
      composer: ['textarea[aria-label*="Grok" i]', 'div[contenteditable="true"][aria-label*="Grok" i]', 'form textarea', 'textarea'],
      sendButton: ['button[aria-label*="Submit" i]', 'button[aria-label*="Send" i]', 'button[type="submit"]'],
      stopPattern: /stop/i,
      verified: false
    }
  ];

  // Exact host or subdomain match — deliberately NOT a substring test, so
  // "notchatgpt.com.evil.test" cannot pick up the ChatGPT adapter.
  function hostMatches(host, pattern) {
    return host === pattern || host.endsWith('.' + pattern);
  }

  // Attachment cards look broadly alike across these tools; a per-adapter list
  // narrows it, and these catch the rest.
  const GENERIC_ATTACHMENT = ['[role="group"][aria-label]', 'button[aria-label]'];

  // Append the generic fallbacks once, so every adapter degrades instead of
  // going silent when a vendor changes its markup.
  for (const a of ADAPTERS) {
    a.composer = a.composer.concat(GENERIC_COMPOSER);
    a.attachmentCard = (a.attachmentCard || []).concat(GENERIC_ATTACHMENT);
    a.removeButton = a.removeButton || ['button[aria-label*="Remove" i]', 'button[aria-label*="Delete" i]'];
  }

  globalThis.AIDLP_ADAPTERS = {
    all: ADAPTERS,

    // Returns the adapter for this page, or null. Null means the extension
    // stays completely inert — no half-attaching via generic selectors.
    //
    // Deliberately strict, and deliberately NOT where the policy's site list is
    // consulted: a host nobody listed must resolve to nothing here, whatever
    // else goes wrong.
    resolve(loc) {
      const host = (loc && loc.hostname) || '';
      return ADAPTERS.find((a) => a.hosts.some((h) => hostMatches(host, h))) || null;
    },

    /**
     * Build an adapter for a host the POLICY added.
     *
     * The caller has to have checked the policy first — this takes the site
     * entry, it does not go looking for one. The selectors are the same generic
     * ones every shipped adapter already falls back to, promoted from last
     * resort to first, plus whatever overrides the server supplied.
     */
    generic(site) {
      const s = site || {};
      const host = String(s.host || '').trim();
      if (!host) return null;

      const named = (v) => (Array.isArray(v) ? v.filter((x) => typeof x === 'string' && x.trim()) : []);

      const a = {
        id: `policy:${host}`,
        label: s.label || host,
        hosts: [host],
        composer: named(s.composer).concat(GENERIC_COMPOSER),
        sendButton: named(s.sendButton).length ? named(s.sendButton) : GENERIC_SEND.slice(),
        stopPattern: /stop/i,
        attachmentCard: GENERIC_ATTACHMENT.slice(),
        removeButton: ['button[aria-label*="Remove" i]', 'button[aria-label*="Delete" i]'],
        // Nothing here has been checked against a real page, which is exactly
        // what the capability probe reports on.
        verified: false,
        fromPolicy: true
      };
      return a;
    }
  };
})();
