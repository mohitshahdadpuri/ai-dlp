// Rendering helpers. Every interpolation in html`` is escaped unless it is the
// result of another html`` (or raw()), so server data can never become markup.

class Raw { constructor(s) { this.s = s; } toString() { return this.s; } }
export const raw = (s) => new Raw(String(s));

export function esc(v) {
  return String(v == null ? '' : v)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

function part(v) {
  if (v == null || v === false || v === true) return '';
  if (v instanceof Raw) return v.s;
  if (Array.isArray(v)) return v.map(part).join('');
  return esc(v);
}

export function html(strings, ...vals) {
  let out = strings[0];
  for (let i = 0; i < vals.length; i++) out += part(vals[i]) + strings[i + 1];
  return new Raw(out);
}

export function mount(el, tpl) {
  el.innerHTML = tpl instanceof Raw ? tpl.s : esc(tpl);
  // Widths come in as data attributes and are set through the CSSOM, which the
  // console's CSP allows (inline style attributes are not).
  el.querySelectorAll('[data-w]').forEach((n) => { n.style.width = `${Number(n.dataset.w) || 0}%`; });
  el.querySelectorAll('[data-flex]').forEach((n) => { n.style.flex = `${Number(n.dataset.flex) || 0} 1 0`; });
}

export const $ = (sel, root = document) => root.querySelector(sel);
export const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];

// ---- domain vocabulary, shared by every view ----
export const ACTIONS = {
  block:   { label: 'Block',   short: 'Stop the prompt',        help: 'The prompt or file is stopped before it reaches the AI tool.' },
  redact:  { label: 'Redact',  short: 'Remove the value',       help: 'The match is removed and the rest of the prompt is sent.' },
  replace: { label: 'Replace', short: 'Swap in a placeholder',  help: 'The match is swapped for a placeholder before sending.' },
  warn:    { label: 'Warn',    short: 'Notify, send as is',     help: 'The user sees a notice; the prompt is sent unchanged.' },
  allow:   { label: 'Allow',   short: 'Log only',               help: 'Detected and logged; nothing is changed.' }
};
export const ACTION_KEYS = Object.keys(ACTIONS);
export const OUTCOMES = { ...ACTIONS, override: { label: 'Override' } };

export const OVERRIDES = {
  never:   { label: 'Never',       long: 'Never',                 help: 'Users cannot bypass this policy.' },
  justify: { label: 'With reason', long: 'With a written reason', help: 'Users may proceed after typing a justification, which is logged.' },
  allow:   { label: 'Allowed',     long: 'Allowed',               help: 'Users may proceed with one click; the choice is logged.' }
};
export const OVERRIDE_KEYS = Object.keys(OVERRIDES);

export const KINDS = {
  ai:      { label: 'AI rule',   engine: 'On-device Ollama model' },
  custom:  { label: 'Custom AI', engine: 'On-device Ollama model (custom rule)' },
  pattern: { label: 'Pattern',   engine: 'Pattern and file scanner' }
};

export const TOOLS = { chatgpt: 'ChatGPT', claude: 'Claude', gemini: 'Gemini', copilot: 'Copilot', deepseek: 'DeepSeek', grok: 'Grok' };
export const toolName = (id) => TOOLS[id] || (String(id || '').startsWith('policy:') ? String(id).slice(7) : (id || 'Unknown'));
export const EVENTS = { submit: 'Prompt submit', paste: 'Paste', 'input-idle': 'Typing', upload: 'File upload', file: 'File upload', image: 'Image upload' };
export const eventName = (id) => EVENTS[id] || (id || '');

export const actionBadge = (a) => html`<span class="badge ${ACTIONS[a] || a === 'override' ? a : 'allow'}">${(OUTCOMES[a] || OUTCOMES.allow).label}</span>`;
export const kindPill = (k) => html`<span class="pill ${KINDS[k] ? k : 'pattern'}">${(KINDS[k] || KINDS.pattern).label}</span>`;

export function timeAgo(when, now = Date.now()) {
  const t = typeof when === 'number' ? when : Date.parse(when);
  if (!Number.isFinite(t)) return '';
  const s = Math.round((now - t) / 1000);
  if (s < 45) return 'just now';
  const m = Math.round(s / 60);
  if (m < 60) return `${m} min ago`;
  const h = Math.round(m / 60);
  if (h < 24) return `${h} h ago`;
  const d = Math.round(h / 24);
  if (d < 30) return `${d} d ago`;
  return new Date(t).toLocaleDateString();
}

export function clock(t) {
  const d = new Date(t);
  return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
}
export function day(t, now = Date.now()) {
  const d = new Date(t), n = new Date(now);
  if (d.toDateString() === n.toDateString()) return 'Today';
  const y = new Date(now - 86400e3);
  if (d.toDateString() === y.toDateString()) return 'Yesterday';
  return d.toLocaleDateString([], { day: 'numeric', month: 'short' });
}

// ---- toasts ----
export function toast(message, { error = false, ms = 3600 } = {}) {
  const host = document.getElementById('toasts');
  if (!host) return;
  const el = document.createElement('div');
  el.className = 'toast' + (error ? ' err' : '');
  el.setAttribute('role', error ? 'alert' : 'status');
  el.textContent = message;
  host.appendChild(el);
  setTimeout(() => el.remove(), ms);
}

// ---- confirm dialog: resolves true/false. `typed` requires the word typed. ----
export function confirmDialog({ title, body, confirm = 'Confirm', danger = false, typed = null }) {
  return new Promise((resolve) => {
    const dlg = document.createElement('dialog');
    dlg.className = 'modal';
    dlg.setAttribute('aria-labelledby', 'dlg-title');
    mount(dlg, html`
      <form method="dialog">
        <div class="modal-body">
          <h2 id="dlg-title">${title}</h2>
          <p>${body}</p>
          ${typed ? html`<label class="field"><span class="label">Type <b>${typed}</b> to confirm</span>
            <input class="input" name="typed" autocomplete="off" required></label>` : ''}
        </div>
        <div class="modal-foot">
          <button class="btn" value="cancel" type="submit" formnovalidate>Cancel</button>
          <button class="btn ${danger ? 'danger solid' : 'primary'}" value="ok" type="submit" data-ok ${typed ? 'disabled' : ''}>${confirm}</button>
        </div>
      </form>`);
    document.body.appendChild(dlg);
    const ok = dlg.querySelector('[data-ok]');
    const input = dlg.querySelector('input[name="typed"]');
    if (input) input.addEventListener('input', () => { ok.disabled = input.value.trim() !== typed; });
    // Escape always cancels, wherever focus is and even when the browser's
    // own cancel is suppressed.
    const onKey = (e) => { if (e.key === 'Escape' && dlg.open) { e.preventDefault(); dlg.close('cancel'); } };
    document.addEventListener('keydown', onKey, true);
    dlg.addEventListener('close', () => {
      document.removeEventListener('keydown', onKey, true);
      resolve(dlg.returnValue === 'ok');
      dlg.remove();
    });
    dlg.showModal();
    (input || ok).focus();
  });
}

export function download(filename, text, type = 'application/json') {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

// ---- icons (stroke, currentColor, decorative) ----
const svg = (d, size = 18) => raw(`<svg width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${d}</svg>`);
export const icon = {
  overview: (s) => svg('<rect x="3" y="3" width="7" height="9" rx="1.5"/><rect x="14" y="3" width="7" height="5" rx="1.5"/><rect x="14" y="12" width="7" height="9" rx="1.5"/><rect x="3" y="16" width="7" height="5" rx="1.5"/>', s),
  audit: (s) => svg('<path d="M8 6h13M8 12h13M8 18h13M3.5 6h.01M3.5 12h.01M3.5 18h.01"/>', s),
  shield: (s) => svg('<path d="M12 2.8 20 6v5.8c0 4.6-3.2 8.1-8 9.9-4.8-1.8-8-5.3-8-9.9V6z"/>', s),
  plus: (s) => svg('<path d="M12 5v14M5 12h14"/>', s),
  upload: (s) => svg('<path d="M12 15V4M7 9l5-5 5 5M4 15v3a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-3"/>', s),
  download: (s) => svg('<path d="M12 4v11M7 10l5 5 5-5M4 20h16"/>', s),
  refresh: (s) => svg('<path d="M21 12a9 9 0 1 1-3-6.7L21 8M21 3v5h-5"/>', s),
  search: (s) => svg('<circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/>', s),
  lock: (s) => svg('<rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>', s),
  logout: (s) => svg('<path d="M15 4h3a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2h-3M10 17l5-5-5-5M15 12H4"/>', s)
};
export const logo = (size = 30) => raw(`<svg width="${size}" height="${size}" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2.8 20 6v5.8c0 4.6-3.2 8.1-8 9.9-4.8-1.8-8-5.3-8-9.9V6z" fill="#3B6CF5"/><circle cx="12" cy="10.4" r="2" fill="#fff"/><path d="M12 12v3.4" stroke="#fff" stroke-width="2" stroke-linecap="round"/></svg>`);
