/**
 * Composer and send-button discovery — the fallback for when adapters.js misses.
 * ---------------------------------------------------------------------------
 * Loaded after adapters.js and before content.js (see the manifest "js" order
 * and CONTENT_FILES in background.js). Publishes globalThis.AIDLP_DISCOVERY.
 *
 * The adapters name each tool's composer by selector, and vendors rename their
 * markup often. When every selector misses, this looks at the page the way a
 * person would: the visible, roomy text box with a "message / prompt / ask"
 * label, low on the page, with a Send button beside it. It scores candidates
 * and only answers when one is a clear winner — a wrong answer would gate an
 * unrelated field, which is worse than reporting "not found".
 *
 * Send-button discovery is deliberately STRICTER than composer discovery. The
 * click gate cancels the press and replays it on whatever it thinks is Send, so
 * mistaking "Attach" or "Send feedback" for Send would eat the user's click.
 * Only an explicit send/submit label, or a submit button in the composer's own
 * form, counts — and only inside the composer's own container.
 *
 * Nothing here touches the network or storage; content.js decides what to
 * remember. Every DOM capability the page might hide behind shadow roots is
 * passed in by the caller, so this stays testable in jsdom.
 */
(() => {
  'use strict';

  // ---- tuning -----------------------------------------------------------
  const MIN_COMPOSER_SCORE = 4;     // below this we say "not found"
  const MIN_LEAD = 1;               // the winner must beat the runner-up by this
  const MIN_SEND_SCORE = 3;
  const CONTAINER_LEVELS = 8;       // how far up from the composer to look for Send
  const CACHE_MS = 2000;            // re-score an element at most this often

  // Words a prompt box describes itself with — aria-label, placeholder, title.
  // "How can I help you today?" (Claude), "Ask Gemini", "Message Grok",
  // "Chat with ChatGPT", "Enter a prompt for Gemini", "Reply…".
  const PROMPTY = /\b(prompt|message|ask|chat|reply|write|type|talk|anything|help|question)\b/i;
  // Fields that are text boxes but never the composer.
  const NOT_A_PROMPT = /\b(search|find|filter|rename|title|subject|url|link|e-?mail|password|user ?name|project name|tag)\b/i;
  const EXCLUDED_INPUT_TYPES = /^(search|email|password|url|tel|number|date|time|hidden|checkbox|radio|file|submit|button)$/i;

  const SENDY = /\b(send|submit)\b/i;
  // A button with one of these in its name is never Send, whatever else it says.
  const NOT_SEND = /\b(stop|cancel|feedback|share|attach|upload|voice|dictat\w*|mic(rophone)?|model|tools?|add|more|menu|search|copy|edit|delete|remove|close|settings|invite|report|email)\b/i;

  const EDITABLE = '[contenteditable="true"], [contenteditable=""], [contenteditable="plaintext-only"], textarea, input:not([type]), input[type="text"]';
  const BUTTONISH = 'button, [role="button"], input[type="submit"]';

  // ---- small DOM helpers -------------------------------------------------
  const attr = (el, name) => (el && el.getAttribute && el.getAttribute(name)) || '';

  function labelOf(el) {
    const parts = [
      attr(el, 'aria-label'), attr(el, 'placeholder'), attr(el, 'aria-placeholder'),
      attr(el, 'data-placeholder'), attr(el, 'title')
    ];
    // ProseMirror/TipTap/Quill draw their placeholder on a child, not the editor.
    try {
      const ph = el.querySelector && el.querySelector('[data-placeholder]');
      if (ph) parts.push(attr(ph, 'data-placeholder'));
    } catch (_) { /* detached */ }
    // aria-labelledby points at visible text elsewhere.
    const ids = attr(el, 'aria-labelledby');
    if (ids && el.ownerDocument) {
      for (const id of ids.split(/\s+/)) {
        const t = el.ownerDocument.getElementById(id);
        if (t) parts.push(t.textContent || '');
      }
    }
    return parts.filter(Boolean).join(' ').trim();
  }

  // What the button calls itself. Class names are kept apart: they may say
  // "send-button", but a framework's class list is long and noisy enough that
  // letting it VETO a button ("…-menu-trigger") would lose real ones.
  function buttonLabel(btn) {
    const text = (btn.textContent || '').trim();
    return [
      attr(btn, 'aria-label'), attr(btn, 'title'), attr(btn, 'data-testid'),
      attr(btn, 'name'), attr(btn, 'value'),
      // Visible text only when short — an icon button has none, a long one is
      // not a send button.
      text.length <= 20 ? text : ''
    ].filter(Boolean).join(' ');
  }

  const classesOf = (el) => (typeof el.className === 'string' ? el.className : '');

  function rectOf(el) {
    try { return el.getBoundingClientRect(); } catch (_) { return null; }
  }

  function viewport(win) {
    const w = (win && win.innerWidth) || 1280;
    const h = (win && win.innerHeight) || 800;
    return { w, h };
  }

  function isVisible(el, win) {
    const r = rectOf(el);
    if (!r || r.width < 2 || r.height < 2) return false;
    try {
      const cs = win && win.getComputedStyle ? win.getComputedStyle(el) : null;
      // Only an explicit 0 — an unset opacity reads as '' and Number('') is 0.
      if (cs && (cs.visibility === 'hidden' || cs.display === 'none'
        || (cs.opacity !== '' && cs.opacity !== undefined && Number(cs.opacity) === 0))) return false;
    } catch (_) { /* treat as visible */ }
    // Hidden from assistive tech or made inert: not something the user types in.
    if (el.closest && el.closest('[aria-hidden="true"], [inert]')) return false;
    return true;
  }

  function isDisabled(el) {
    return !!(el.disabled || attr(el, 'aria-disabled') === 'true'
      || (el.hasAttribute && el.hasAttribute('readonly')));
  }

  /**
   * Make a discoverer bound to one page.
   *
   *   doc, win     — the document and window
   *   label        — the tool's display name ("Claude"); a box that names it is
   *                  almost certainly the composer
   *   queryAll     — (selectors[]) => elements, shadow-DOM aware
   *   isOwnUi      — (el) => true for our own panel and status pill
   */
  function create({ doc, win, label = '', queryAll, isOwnUi } = {}) {
    const d = doc || (typeof document !== 'undefined' ? document : null);
    const w = win || (typeof window !== 'undefined' ? window : null);
    const all = queryAll || ((sels) => Array.from(d.querySelectorAll(sels.join(', '))));
    const ownUi = isOwnUi || (() => false);
    const toolName = String(label || '').trim();
    const toolRe = toolName ? new RegExp(`\\b${toolName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`, 'i') : null;

    const scoreCache = new WeakMap();   // el -> { at, result }

    // ---- send button ---------------------------------------------------
    /**
     * The element whose subtree is "the composer's own area": climb from the
     * composer until the ancestor holds a button, but stop before it grows to
     * most of the page (where unrelated buttons live) or at a <form>, which is
     * exactly the boundary the site drew itself.
     */
    function containerOf(composer) {
      const vp = viewport(w);
      let node = composer;
      let best = null;
      for (let i = 0; i < CONTAINER_LEVELS && node && node.parentElement; i++) {
        node = node.parentElement;
        const r = rectOf(node);
        if (r && r.height > vp.h * 0.6 && r.width > vp.w * 0.8) break;   // grown into the page
        best = node;
        if (node.tagName === 'FORM') break;
      }
      return best;
    }

    function scoreSend(btn, composer, form) {
      if (!btn || btn === composer) return -Infinity;
      if (ownUi(btn)) return -Infinity;
      const label = buttonLabel(btn);
      if (NOT_SEND.test(label)) return -Infinity;
      let s = 0;
      if (SENDY.test(label)) s += 4;
      else if (!label && SENDY.test(classesOf(btn))) s += 3;   // unlabelled icon button, class "send-button"
      const isSubmit = (btn.tagName === 'BUTTON' && (attr(btn, 'type') || 'submit').toLowerCase() === 'submit' && btn.closest && btn.closest('form'))
        || (btn.tagName === 'INPUT' && attr(btn, 'type').toLowerCase() === 'submit');
      if (isSubmit && form && btn.closest('form') === form) s += 3;
      return s;
    }

    /** All confident send buttons for this composer, best first. */
    function sendCandidates(composer) {
      if (!composer) return [];
      const box = containerOf(composer);
      if (!box || typeof box.querySelectorAll !== 'function') return [];
      const form = composer.closest ? composer.closest('form') : null;
      const out = [];
      for (const btn of box.querySelectorAll(BUTTONISH)) {
        const s = scoreSend(btn, composer, form);
        if (s >= MIN_SEND_SCORE) out.push({ el: btn, score: s });
      }
      return out.sort((a, b) => b.score - a.score);
    }

    /** The enabled, visible send button for this composer, or null. */
    function findSendButton(composer) {
      for (const c of sendCandidates(composer)) {
        if (isDisabled(c.el)) continue;
        if (!isVisible(c.el, w)) continue;
        return c.el;
      }
      return null;
    }

    /** Is `btn` (something the user pressed) this composer's send button? */
    function isSendButton(btn, composer) {
      if (!btn || !composer) return false;
      return sendCandidates(composer).some((c) => c.el === btn);
    }

    // ---- composer --------------------------------------------------------
    function scoreComposer(el) {
      const now = Date.now();
      const hit = scoreCache.get(el);
      if (hit && now - hit.at < CACHE_MS) return hit.result;
      const result = scoreUncached(el);
      scoreCache.set(el, { at: now, result });
      return result;
    }

    function scoreUncached(el) {
      const reasons = [];
      const no = (why) => ({ score: -Infinity, reasons: [why] });

      if (!el || el.nodeType !== 1) return no('not an element');
      if (ownUi(el)) return no('our own UI');
      if (el.tagName === 'INPUT' && EXCLUDED_INPUT_TYPES.test(attr(el, 'type'))) return no('input type');
      const role = attr(el, 'role').toLowerCase();
      if (role === 'searchbox') return no('searchbox');
      if (isDisabled(el)) return no('disabled');
      if (!isVisible(el, w)) return no('not visible');

      const r = rectOf(el);
      if (r.height < 12 || r.width < 120) return no('too small');

      let s = 0;
      const lbl = labelOf(el);
      if (NOT_A_PROMPT.test(lbl)) { s -= 6; reasons.push('label says not a prompt'); }
      if (PROMPTY.test(lbl)) { s += 3; reasons.push('prompt-like label'); }
      if (toolRe && toolRe.test(lbl)) { s += 3; reasons.push('label names the tool'); }

      const isField = el.tagName === 'INPUT';
      if (!isField) { s += 1; reasons.push('multi-line editor'); } else { s -= 1; }
      if (role === 'textbox') { s += 1; reasons.push('role=textbox'); }
      if (role === 'combobox') s -= 3;
      if (attr(el, 'aria-multiline') === 'true') s += 1;

      const vp = viewport(w);
      if (r.width >= 300) s += 1;
      if (r.width >= vp.w * 0.3) s += 1;
      if (r.top + r.height / 2 > vp.h * 0.35) { s += 1; reasons.push('lower part of the page'); }

      const active = d && d.activeElement;
      if (active && (active === el || (el.contains && el.contains(active)))) { s += 2; reasons.push('focused'); }
      if (el.closest && el.closest('form')) s += 1;
      const hasSend = !!(findSendButton(el) || sendCandidates(el).length);
      if (hasSend) { s += 2; reasons.push('has a send button'); }

      // Size and position say "a big box low on the page", which a notes field
      // or a code editor can be too. Without something that says "this is
      // where you talk to the tool", it stays below the bar.
      const identified = PROMPTY.test(lbl) || (toolRe && toolRe.test(lbl)) || hasSend;
      if (!identified) {
        reasons.push('nothing identifies it as the prompt box');
        s = Math.min(s, MIN_COMPOSER_SCORE - 1);
      }

      return { score: s, reasons };
    }

    /**
     * Pick the composer on this page, or null when nothing is a clear winner.
     * Nested editables (a wrapper and its inner editor) are one candidate: the
     * innermost is kept, since that is where text actually lands.
     */
    let discoveryState = 'not-found';
    function findComposer() {
      discoveryState = 'not-found';
      let els;
      try { els = all([EDITABLE]); } catch (_) { return null; }
      const cands = els.filter((el) => !els.some((o) => o !== el && el.contains && el.contains(o)));

      const scored = [];
      for (const el of cands) {
        const { score, reasons } = scoreComposer(el);
        if (score >= MIN_COMPOSER_SCORE) scored.push({ el, score, reasons, area: areaOf(el) });
      }
      if (!scored.length) return null;
      scored.sort((a, b) => (b.score - a.score) || (b.area - a.area));
      const [best, next] = scored;
      if (next && best.score - next.score < MIN_LEAD) {
        // A tie is only acceptable when the runner-up is clearly secondary:
        // much smaller (a caption field beside a real composer).
        if (next.area * 2 > best.area) { discoveryState = 'ambiguous'; return null; }
      }
      discoveryState = 'found';
      return best;
    }

    function areaOf(el) {
      const r = rectOf(el);
      return r ? r.width * r.height : 0;
    }

    /** Would `el` pass as the composer? For typing events on an unknown box. */
    function isComposer(el) {
      return scoreComposer(el).score >= MIN_COMPOSER_SCORE;
    }

    // Discovery is a fallback inside the gate's hot path. A page shape we did
    // not anticipate must make it answer "don't know", never throw into the
    // gate and take the real protection down with it.
    const safe = (fn, fallback) => (...args) => {
      try { return fn(...args); } catch (_) { return fallback; }
    };

    return {
      findComposer: safe(findComposer, null),
      state: () => discoveryState,
      isVisualCandidate: safe((el) => {
        if (!el || !el.matches(EDITABLE) || ownUi(el) || isDisabled(el) || !isVisible(el,w)) return false;
        if (NOT_A_PROMPT.test(labelOf(el)) || ['searchbox','combobox'].includes(attr(el,'role'))) return false;
        if (el.tagName === 'INPUT' && EXCLUDED_INPUT_TYPES.test(attr(el,'type'))) return false;
        const r = rectOf(el);
        return r.width >= 120 && r.height >= 12;
      }, false),
      isComposer: safe(isComposer, false),
      scoreComposer: safe(scoreComposer, { score: -Infinity, reasons: ['error'] }),
      findSendButton: safe(findSendButton, null),
      isSendButton: safe(isSendButton, false),
      isVisible: safe((el) => isVisible(el, w), false)
    };
  }

  // ---- remembering what was found ------------------------------------------
  const cssEscape = (v) => String(v).replace(/["\\]/g, '\\$&');

  // An id that a framework generated (":r1a:", "radix-123", long hex) changes on
  // every load, so remembering it would remember nothing.
  // React's useId gives ":r3:" or, newer, "_r_3v_" (seen on grok.com as
  // "base-ui-_r_3v_").
  const looksGenerated = (s) => /[:]|\d{4,}|[a-f0-9]{10,}|_r_|_[a-z0-9]{1,4}_$/i.test(s)
    || /^(radix|headlessui|mui|react|ember|ng|base-ui)-/i.test(s);
  // Classes that describe state rather than identity.
  const STATE_CLASS = /(focus|active|hover|blank|empty|selected|disabled|open|visible|hidden|ng-|is-|has-)/i;

  /**
   * A selector that finds `el` again on the next visit, or null. Tried from the
   * most to the least stable attribute, and only kept if it names exactly this
   * element in its root — a selector that also matches the search box would
   * be worse than none.
   */
  function selectorFor(el) {
    try { return selectorForUnsafe(el); } catch (_) { return null; }
  }

  function selectorForUnsafe(el) {
    if (!el || !el.tagName) return null;
    const root = el.getRootNode ? el.getRootNode() : el.ownerDocument;
    if (!root || !root.querySelectorAll) return null;
    const tag = el.tagName.toLowerCase();
    const unique = (sel) => {
      try {
        const hits = root.querySelectorAll(sel);
        return hits.length === 1 && hits[0] === el;
      } catch (_) { return false; }
    };

    // data-testid first: it exists precisely to be a stable hook, where an id
    // is often a framework's.
    const tries = [];
    const testid = attr(el, 'data-testid');
    if (testid && testid.length <= 80) tries.push(`${tag}[data-testid="${cssEscape(testid)}"]`);
    if (el.id && !looksGenerated(el.id)) tries.push(`#${el.id.replace(/([^\w-])/g, '\\$1')}`);
    for (const a of ['aria-label', 'placeholder', 'name', 'data-placeholder']) {
      const v = attr(el, a);
      if (v && v.length <= 80) tries.push(`${tag}[${a}="${cssEscape(v)}"]`);
    }
    const classes = (typeof el.className === 'string' ? el.className : '')
      .split(/\s+/).filter((c) => c && c.length < 30 && !looksGenerated(c) && !STATE_CLASS.test(c) && /^[A-Za-z_][\w-]*$/.test(c));
    if (classes.length) tries.push(`${tag}.${classes.slice(0, 2).join('.')}`);

    for (const sel of tries) if (unique(sel)) return sel;
    return null;
  }

  globalThis.AIDLP_DISCOVERY = {
    create, selectorFor, labelOf,
    // Exposed for tests and for tuning from the console.
    MIN_COMPOSER_SCORE, MIN_SEND_SCORE
  };
})();
