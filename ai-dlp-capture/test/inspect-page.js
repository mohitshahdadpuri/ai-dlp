/**
 * Selector diagnostic — paste this whole file into the DevTools Console of the
 * AI tool you are checking (ChatGPT, Claude, Gemini, Grok, or one you are adding
 * through the policy's site list), on the real page.
 *
 * It answers three questions:
 *   1. Does the adapter's composer selector match anything here?
 *   2. If not, what SHOULD it be? (it lists real editable candidates)
 *   3. What does the send button look like right now?
 *
 * Type a couple of characters into the message box FIRST — several of these
 * tools only render their send button once the box has content.
 *
 * Copy the output back into the adapter entry in adapters.js.
 */
(() => {
  const CANDIDATE_COMPOSERS = [
    '#prompt-textarea',
    'rich-textarea div.ql-editor[contenteditable="true"]',
    'div.ql-editor[contenteditable="true"]',
    'rich-textarea [contenteditable="true"]',
    'textarea#userInput',
    'textarea#chat-input',
    'div[contenteditable="true"][aria-label*="prompt to Claude" i]',
    'div[contenteditable="true"].ProseMirror',
    'textarea[aria-label*="Grok" i]',
    'form div[contenteditable="true"]',
    'form textarea',
    'div[contenteditable="true"][role="textbox"]',
    'main div[contenteditable="true"]',
    'main textarea',
    'div[contenteditable="true"]',
    'textarea'
  ];

  const CANDIDATE_SEND = [
    '[data-testid="send-button"]',
    'button.send-button',
    'button[aria-label*="Send" i]',
    'button[aria-label*="Submit" i]',
    'button[title*="Send" i]',
    'button[title*="Submit" i]',
    'form button[type="submit"]',
    'button[type="submit"]'
  ];

  // Descend into open shadow roots, like the extension does.
  const deepAll = (sel, root = document, out = []) => {
    root.querySelectorAll(sel).forEach((el) => out.push(el));
    root.querySelectorAll('*').forEach((el) => { if (el.shadowRoot) deepAll(sel, el.shadowRoot, out); });
    return out;
  };

  const describe = (el) => {
    if (!el) return '(none)';
    const id = el.id ? '#' + el.id : '';
    const cls = (el.className && typeof el.className === 'string')
      ? '.' + el.className.trim().split(/\s+/).slice(0, 3).join('.') : '';
    const aria = el.getAttribute && el.getAttribute('aria-label');
    const testid = el.getAttribute && el.getAttribute('data-testid');
    const inShadow = el.getRootNode && el.getRootNode() !== document;
    return `<${el.tagName.toLowerCase()}>${id}${cls}` +
      (testid ? ` [data-testid="${testid}"]` : '') +
      (aria ? ` [aria-label="${aria}"]` : '') +
      (inShadow ? '  ** INSIDE SHADOW DOM **' : '');
  };

  const isVisible = (el) => !!(el && el.getClientRects && el.getClientRects().length);

  console.log('%c=== AI-DLP page inspection ===', 'font-weight:bold;font-size:14px');
  console.log('host:', location.hostname, '| frames on page:', window.frames.length);

  console.log('%c\n--- composer candidates that MATCH ---', 'font-weight:bold');
  let anyComposer = false;
  for (const sel of CANDIDATE_COMPOSERS) {
    const hits = deepAll(sel).filter(isVisible);
    if (!hits.length) continue;
    anyComposer = true;
    console.log(`  ${hits.length}x  ${sel}\n        → ${describe(hits[0])}`);
  }
  if (!anyComposer) console.warn('  NOTHING matched — the composer is likely in a closed shadow root or an iframe.');

  console.log('%c\n--- every visible editable element (ground truth) ---', 'font-weight:bold');
  const editables = deepAll('[contenteditable="true"], textarea, input[type="text"]').filter(isVisible);
  editables.forEach((el, i) => console.log(`  [${i}] ${describe(el)}`));
  if (!editables.length) console.warn('  none found');

  console.log('%c\n--- send button candidates that MATCH ---', 'font-weight:bold');
  let anySend = false;
  for (const sel of CANDIDATE_SEND) {
    const hits = deepAll(sel).filter(isVisible);
    if (!hits.length) continue;
    anySend = true;
    console.log(`  ${hits.length}x  ${sel}\n        → ${describe(hits[0])}`);
  }
  if (!anySend) console.warn('  none matched — did you type something into the box first?');

  console.log('%c\n--- all visible buttons near the composer ---', 'font-weight:bold');
  const composer = editables[0];
  if (composer) {
    const form = composer.closest('form') || composer.parentElement?.parentElement?.parentElement;
    const btns = form ? Array.from(form.querySelectorAll('button')).filter(isVisible) : [];
    btns.forEach((b, i) => console.log(`  [${i}] ${describe(b)}`));
    if (!btns.length) console.log('  none');
  }

  console.log('%c\n--- file input present? ---', 'font-weight:bold');
  const fileInputs = deepAll('input[type="file"]');
  console.log(`  ${fileInputs.length} input[type=file] found`,
    fileInputs.length ? '' : '— tool may use the File System Access API, which cannot be intercepted');

  console.log('%c\n--- shadow DOM in use? ---', 'font-weight:bold');
  const hosts = [];
  document.querySelectorAll('*').forEach((el) => { if (el.shadowRoot) hosts.push(el); });
  console.log(`  ${hosts.length} open shadow roots`,
    hosts.length ? '(first: ' + describe(hosts[0]) + ')' : '');

  console.log('\nPaste this output into the adapter entry review.');
})();
