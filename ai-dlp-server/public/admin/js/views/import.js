import { api } from '../api.js';
import { html, mount, $, actionBadge, kindPill, toast } from '../ui.js';

const MAX_BYTES = 1024 * 1024;

export const SAMPLE_PACK = {
  policies: [
    {
      name: 'Internal project codenames', category: 'Custom AI Rules', action: 'replace', override: 'justify', status: 'active',
      detectors: ['ProjectCodename'], placeholder: 'CODENAME',
      description: 'Masks confidential internal project codenames before prompt submission.',
      llmPrompt: 'Confidential internal project codenames, operation names, or unreleased initiative titles (e.g. Project Orion, Operation Phoenix).',
      llmExamples: [{ text: 'Share the timeline for Project Orion with ops.', value: 'Project Orion' }]
    },
    {
      name: 'Unpublished M&A deal terms', category: 'Custom AI Rules', action: 'block', override: 'never', status: 'active',
      detectors: ['ConfidentialDeal'], placeholder: 'DEAL',
      description: 'Blocks confidential acquisition prices and term-sheet figures.',
      llmPrompt: 'Non-public acquisition bid prices, valuation multiples, or confidential merger term-sheet details.',
      llmExamples: [{ text: 'Our revised buyout offer is $145M all-cash.', value: '$145M all-cash' }]
    }
  ]
};

// Pasted text → request payload. JSON when it looks like JSON, else line rules.
export function toPayload(raw) {
  const text = String(raw || '').trim();
  if (!text) return { empty: true };
  if (text.startsWith('[') || text.startsWith('{')) {
    try {
      const parsed = JSON.parse(text);
      return { payload: Array.isArray(parsed) ? { policies: parsed } : parsed };
    } catch (err) {
      return { error: `This looks like JSON but does not parse: ${err.message}` };
    }
  }
  return { payload: { text } };
}

export function describeError(e) {
  if (e.line != null) return `Line ${e.line}: ${e.message}`;
  if (e.index != null) return `Rule ${e.index + 1}: ${e.message}`;
  return e.message;
}

export async function render(root, ctx) {
  const { store, navigate } = ctx;
  const state = { raw: '', result: null, error: null, checking: false, importing: false, file: null };
  let timer = null;
  let seq = 0;
  ctx.setGuard(() => (state.raw.trim() && !state.importing ? 'Leave without importing? The pasted rules will be lost.' : null));

  mount(root, html`
    <div class="page">
      <nav class="crumbs" aria-label="Breadcrumb"><a href="#/policies">Policies</a><span aria-hidden="true">/</span><span>Import a pack</span></nav>
      <div class="page-head">
        <div><h1>Import a policy pack</h1><p>Add several custom AI rules at once. Rules are checked before anything is saved. A rule whose detector matches an existing custom rule updates it.</p></div>
        <div class="seg" role="group" aria-label="How to add">
          <button type="button" data-gowrite aria-pressed="false">Write a rule</button>
          <button type="button" aria-pressed="true">Import a pack</button></div>
      </div>
      <div class="split">
        <section class="card card-pad main stack-lg">
          <label class="drop" data-drop>
            <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="#2453D6" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 15V4M7 9l5-5 5 5M4 15v3a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-3"/></svg>
            <b data-dropname>Drop a .json or .txt policy pack</b>
            <span class="muted">or <span class="link">browse files</span> · max 1 MB</span>
            <input type="file" accept=".json,.txt,application/json,text/plain" data-file>
          </label>
          <label class="field">
            <span class="label">Or paste rules</span>
            <textarea class="textarea mono" rows="9" data-raw placeholder='[{"name":"Customer tier pricing","detectors":["TierPricing"],"action":"block","llmPrompt":"Confidential discount tables and customer pricing quotes"}]'></textarea>
            <span class="hint">A JSON array of policies, <code>{ "policies": [...] }</code>, or one rule per line: <code>Detector | action | instruction | PLACEHOLDER</code></span>
          </label>
          <div data-result aria-live="polite"></div>
          <div class="form-foot">
            <button type="button" class="btn" data-sample>Load sample pack</button>
            <button type="button" class="btn primary" data-import disabled>Import rules</button>
          </div>
        </section>
        <aside class="card card-pad side stack help muted">
          <h2 class="k">Pack format</h2>
          <p>Each rule needs a <b>name</b>, at least one <b>detector</b> and an <b>action</b> (block, redact, replace, warn or allow). An <b>llmPrompt</b> tells the on-device model what to find.</p>
          <p>Optional: <code>override</code> (never, justify, allow), <code>placeholder</code>, <code>llmExamples</code> (<code>[{ "text", "value" }]</code>), <code>status</code>, <code>category</code>, <code>description</code>.</p>
          <p>Built-in policy IDs cannot be replaced by an import.</p>
        </aside>
      </div>
    </div>`);

  const rawEl = $('[data-raw]', root);
  const importBtn = $('[data-import]', root);

  function paintResult() {
    const el = $('[data-result]', root);
    const r = state.result;
    if (state.error) { mount(el, html`<div class="banner err" role="alert">${state.error}</div>`); importBtn.disabled = true; return; }
    if (!r) { mount(el, state.checking ? html`<div class="muted">Checking…</div>` : ''); importBtn.disabled = true; importBtn.textContent = 'Import rules'; return; }
    const updates = r.rules.filter((x) => x.willUpdate).length;
    mount(el, html`<div class="result">
      ${r.rules.length ? html`<div class="rhead ok">${r.rules.length} ${r.rules.length === 1 ? 'rule' : 'rules'} ready to import${updates ? ` · ${updates} will update existing` : ''}</div>` : ''}
      ${r.rules.map((x) => html`<div class="rrow"><span class="nm">${x.name}</span>${x.willUpdate ? html`<span class="pill modified">Updates existing</span>` : html`<span class="pill new">New</span>`}
        ${kindPill(x.kind)}<span class="mono subtle">${x.detectors.join(', ')}</span>${actionBadge(x.action)}</div>`)}
      ${r.errors.length ? html`<div class="rhead err">${r.errors.length} ${r.errors.length === 1 ? 'entry' : 'entries'} will be skipped</div>
        ${r.errors.map((e) => html`<div class="rrow err-text">${describeError(e)}</div>`)}` : ''}
    </div>`);
    importBtn.disabled = !r.rules.length || state.importing;
    importBtn.textContent = r.rules.length ? `Import ${r.rules.length} ${r.rules.length === 1 ? 'rule' : 'rules'} & publish` : 'Import rules';
  }

  async function check() {
    const mine = ++seq;
    const { empty, error, payload } = toPayload(state.raw);
    state.result = null; state.error = error || null;
    if (empty || error) { state.checking = false; paintResult(); return; }
    state.checking = true; paintResult();
    try {
      const r = await api.validatePack(payload);
      if (mine !== seq) return;
      state.result = r;
    } catch (err) {
      if (mine !== seq) return;
      state.error = err.data && Array.isArray(err.data.errors) && err.data.errors.length
        ? err.data.errors.map(describeError).join(' · ') : err.message;
    }
    state.checking = false;
    paintResult();
  }

  const schedule = () => { clearTimeout(timer); timer = setTimeout(check, 350); };

  function setRaw(text) {
    state.raw = text;
    rawEl.value = text;
    check();
  }

  async function takeFile(file) {
    if (!file) return;
    if (file.size > MAX_BYTES) { state.error = `${file.name} is larger than 1 MB.`; state.result = null; paintResult(); return; }
    $('[data-dropname]', root).textContent = file.name;
    setRaw(await file.text());
  }

  rawEl.addEventListener('input', () => { state.raw = rawEl.value; schedule(); });
  $('[data-file]', root).addEventListener('change', (e) => takeFile(e.target.files && e.target.files[0]));
  const drop = $('[data-drop]', root);
  drop.addEventListener('dragover', (e) => { e.preventDefault(); drop.classList.add('over'); });
  drop.addEventListener('dragleave', () => drop.classList.remove('over'));
  drop.addEventListener('drop', (e) => { e.preventDefault(); drop.classList.remove('over'); takeFile(e.dataTransfer.files && e.dataTransfer.files[0]); });

  root.addEventListener('click', async (e) => {
    if (e.target.closest('[data-gowrite]')) return navigate('/policies/new');
    if (e.target.closest('[data-sample]')) return setRaw(JSON.stringify(SAMPLE_PACK, null, 2));
    if (!e.target.closest('[data-import]')) return;
    const { payload } = toPayload(state.raw);
    if (!payload) return;
    state.importing = true;
    importBtn.disabled = true;
    importBtn.textContent = 'Importing…';
    try {
      const d = await api.uploadPack(payload);
      await store.loadPolicies().catch(() => {});
      toast(`Imported ${d.imported} ${d.imported === 1 ? 'rule' : 'rules'} · v${d.version}${d.errors && d.errors.length ? ` · ${d.errors.length} skipped` : ''}`);
      state.raw = '';
      navigate('/policies?kind=custom');
    } catch (err) {
      state.importing = false;
      state.error = `Not imported: ${err.message}`;
      paintResult();
    }
  });

  paintResult();
  rawEl.focus();
  return () => clearTimeout(timer);
}

export const title = 'Import a pack';
