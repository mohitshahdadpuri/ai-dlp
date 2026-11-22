import { api } from '../api.js';
import { html, mount, $, ACTIONS, ACTION_KEYS, OVERRIDES, OVERRIDE_KEYS, toast } from '../ui.js';
import { placeholderFor } from './policies.js';

const DETECTOR_RE = /^[A-Za-z][A-Za-z0-9_]{1,59}$/;

// Validation shared by the live checklist and submit. Returns { errors, checks }.
export function validateRule(f, policies, editingId) {
  const errors = {};
  if (!f.name.trim()) errors.name = 'Give the policy a name.';
  if (!f.detector.trim()) errors.detector = 'Name the entity type the model returns.';
  else if (!DETECTOR_RE.test(f.detector.trim())) errors.detector = 'Letters, digits and _ only, starting with a letter (e.g. ProjectCodename).';
  const clash = policies.find((p) => p.id !== editingId && (p.detectors || []).some((d) => d.toLowerCase() === f.detector.trim().toLowerCase()));
  if (f.detector.trim() && !errors.detector && clash) errors.detector = `Already used by "${clash.name}".`;
  if (!f.prompt.trim()) errors.prompt = 'Describe what the model should find.';
  const exBoth = f.exText.trim() && f.exVal.trim();
  const exFound = exBoth && f.exText.includes(f.exVal.trim());
  if ((f.exText.trim() || f.exVal.trim()) && !exBoth) errors.example = 'Fill in both the example prompt and its value, or neither.';
  else if (exBoth && !exFound) errors.example = 'The value must appear exactly in the example prompt.';
  if (f.placeholder && !/^[A-Za-z0-9_]{1,30}$/.test(f.placeholder.trim())) errors.placeholder = 'Letters, digits and _ only.';

  const checks = [
    { ok: Boolean(f.detector.trim()) && !errors.detector, text: f.detector.trim() && !errors.detector ? `Entity type "${f.detector.trim()}" is unique across ${policies.length} policies` : 'Entity type is set and unique' },
    { ok: Boolean(exFound), text: exFound ? 'The example value appears in the example prompt' : 'Add an example: it improves recall on small models' },
    { ok: f.prompt.trim().length >= 30, text: f.prompt.trim().length >= 30 ? 'Instruction is specific' : 'Make the instruction specific: name the shape of the value and give an example or two' }
  ];
  return { errors, checks };
}

export function previewOutcome(f) {
  const val = f.exVal.trim();
  const text = f.exText || '';
  const i = val ? text.indexOf(val) : -1;
  const parts = i === -1 ? { before: text, value: '', after: '' } : { before: text.slice(0, i), value: val, after: text.slice(i + val.length) };
  const outcome = {
    block: { kind: 'text', text: 'Nothing is sent. The user sees why and, if allowed, can override with a reason.' },
    redact: { kind: 'parts', before: parts.before, mid: '', after: parts.after },
    replace: { kind: 'parts', before: parts.before, mid: parts.value ? placeholderFor(f.placeholder || f.detector) : '', after: parts.after },
    warn: { kind: 'text', text },
    allow: { kind: 'text', text }
  }[f.action];
  return { parts, outcome };
}

export async function render(root, ctx) {
  const { store, route, navigate } = ctx;
  if (!store.loaded) await store.loadPolicies().catch(() => {});
  const editingId = route.params.id;
  const existing = editingId ? store.policies.find((p) => p.id === editingId) : null;

  if (editingId && (!existing || !existing.custom)) {
    mount(root, html`<div class="page"><div class="card state">
      <b>${existing ? 'Built-in policies are not edited here' : 'Policy not found'}</b>
      <span>${existing ? 'Change its action, override and status from the Policies screen.' : `No policy with ID ${editingId}.`}</span>
      <a class="btn" href="#/policies${existing ? '/' + encodeURIComponent(existing.id) : ''}">Back to policies</a></div></div>`);
    return;
  }

  const ex = existing && (existing.llmExamples || [])[0];
  const initial = {
    name: existing ? existing.name : '',
    category: existing ? existing.category : 'Custom AI Rules',
    description: existing ? existing.description || '' : '',
    prompt: existing ? existing.llmPrompt || '' : '',
    detector: existing ? (existing.detectors || [])[0] || '' : '',
    placeholder: existing ? existing.placeholder || '' : '',
    exText: ex ? ex.text : '',
    exVal: ex ? ex.value : '',
    action: existing ? existing.action : 'replace',
    override: existing ? existing.override || 'justify' : 'justify',
    status: existing ? existing.status : 'active'
  };
  const f = { ...initial };
  let showErrors = false;
  let saving = false;
  const dirty = () => JSON.stringify(f) !== JSON.stringify(initial);
  ctx.setGuard(() => (dirty() && !saving ? 'Leave without saving? Your changes to this rule will be lost.' : null));

  const field = (key, label, { type = 'input', hint = '', mono = false, opt = false, placeholder = '' } = {}) => html`
    <label class="field">
      <span class="label">${label}${opt ? html` <span class="opt">(optional)</span>` : ''}</span>
      ${type === 'textarea'
        ? html`<textarea class="textarea" data-f="${key}" placeholder="${placeholder}" aria-describedby="h-${key} e-${key}">${f[key]}</textarea>`
        : html`<input class="input ${mono ? 'mono' : ''}" data-f="${key}" value="${f[key]}" placeholder="${placeholder}" aria-describedby="h-${key} e-${key}" autocomplete="off">`}
      ${hint ? html`<span class="hint" id="h-${key}">${hint}</span>` : ''}
      <span class="err-text" id="e-${key}" data-err="${key}"></span>
    </label>`;

  mount(root, html`
    <div class="page">
      <nav class="crumbs" aria-label="Breadcrumb"><a href="#/policies">Policies</a><span aria-hidden="true">/</span>
        <span>${existing ? existing.name : 'New custom AI rule'}</span></nav>
      <div class="page-head">
        <div>
          <h1>${existing ? 'Edit custom AI rule' : 'Add a custom AI rule'}</h1>
          <p>Teach the on-device Ollama model a new kind of sensitive content. Rules extend its system prompt and output schema on every endpoint scan.</p>
        </div>
        ${existing ? '' : html`<div class="seg" role="group" aria-label="How to add">
          <button type="button" aria-pressed="true">Write a rule</button>
          <button type="button" data-goimport aria-pressed="false">Import a pack</button></div>`}
      </div>
      <div class="split">
        <form class="main stack-lg" novalidate data-form>
          <section class="card card-pad stack-lg">
            <div class="step"><span class="num">1</span><h2>Identify the rule</h2></div>
            <div class="grid-2">
              ${field('name', 'Policy name', { placeholder: 'e.g. Internal project codenames' })}
              ${field('category', 'Category')}
            </div>
            ${field('description', 'Description', { opt: true, placeholder: 'Shown to admins in the policy list' })}
          </section>
          <section class="card card-pad stack-lg">
            <div class="step"><span class="num">2</span><h2>Tell the model what to find</h2></div>
            ${field('prompt', 'Extraction instruction', { type: 'textarea',
              placeholder: 'e.g. Confidential internal project codenames, operation names or unreleased initiative titles (e.g. Project Orion, Operation Phoenix).',
              hint: 'Describe what to extract verbatim. Be specific: name the shape of the value and give one or two real-looking examples.' })}
            <div class="grid-2">
              ${field('detector', 'Entity type', { mono: true, placeholder: 'ProjectCodename', hint: 'PascalCase key returned in the model\'s JSON.' })}
              ${field('placeholder', 'Placeholder prefix', { mono: true, opt: true, placeholder: 'CODENAME', hint: 'Used when the action is Replace.' })}
            </div>
            <div class="subcard">
              <div class="row between"><span class="label">Few-shot example</span><span class="hint">Improves recall on small models</span></div>
              <div class="grid-2">
                ${field('exText', 'Example prompt', { placeholder: 'We launch Project Helios in Q3.' })}
                ${field('exVal', 'Exact value in that prompt', { placeholder: 'Project Helios' })}
              </div>
              <span class="err-text" role="alert" data-err="example"></span>
            </div>
          </section>
          <section class="card card-pad stack-lg">
            <div class="step"><span class="num">3</span><h2>Decide what happens</h2></div>
            <div class="field"><span class="label" id="act-l">Action</span>
              <div class="choices" role="group" aria-labelledby="act-l" data-actions></div></div>
            <div class="grid-2">
              <label class="field"><span class="label">User override</span>
                <select class="select" data-f="override">${OVERRIDE_KEYS.map((o) => html`<option value="${o}" ${f.override === o ? 'selected' : ''}>${OVERRIDES[o].long}</option>`)}</select>
                <span class="hint" data-ovr-help>${OVERRIDES[f.override].help}</span></label>
              <div class="row"><button type="button" class="switch" role="switch" aria-checked="${String(f.status === 'active')}" aria-labelledby="enf-l" data-status></button>
                <span id="enf-l">Enforce as soon as it's saved</span></div>
            </div>
          </section>
          <div class="err-text" role="alert" data-form-error></div>
          <div class="form-foot">
            <a class="btn" href="#/policies${existing ? '/' + encodeURIComponent(existing.id) : ''}">Cancel</a>
            <button type="submit" class="btn primary" data-save>${existing ? 'Save changes' : 'Save & publish'}</button>
          </div>
        </form>
        <aside class="side stack-lg" aria-label="Live preview">
          <section class="preview" data-preview aria-live="polite"></section>
          <section class="card card-pad stack"><h2 class="k">Before you publish</h2><div class="checks" data-checks></div></section>
        </aside>
      </div>
    </div>`);

  const form = $('[data-form]', root);

  function paintActions() {
    mount($('[data-actions]', root), html`${ACTION_KEYS.map((a) => html`
      <button type="button" class="choice" data-act="${a}" aria-pressed="${String(f.action === a)}"><b>${ACTIONS[a].label}</b><span>${ACTIONS[a].short}</span></button>`)}`);
  }

  function paintSide() {
    const { parts, outcome } = previewOutcome(f);
    const { errors, checks } = validateRule(f, store.policies, editingId);
    mount($('[data-preview]', root), html`
      <div class="row between"><h2>What the user's prompt becomes</h2><span class="badge ${f.action}">${ACTIONS[f.action].label}</span></div>
      <div class="stack"><div class="cap">Typed</div>
        <div class="say">${parts.before || parts.value ? html`${parts.before}${parts.value ? html`<mark>${parts.value}</mark>` : ''}${parts.after}` : html`<span class="cap">Add an example prompt to preview it.</span>`}</div></div>
      <div class="stack"><div class="cap">Sent to the AI tool</div>
        <div class="say">${outcome.kind === 'text' ? outcome.text : html`${outcome.before}${outcome.mid ? html`<span class="tok ph">${outcome.mid}</span>` : ''}${outcome.after}`}</div></div>`);
    mount($('[data-checks]', root), html`${checks.map((c) => html`
      <div class="check-row"><span class="mk ${c.ok ? 'ok' : 'bad'}" aria-hidden="true">${c.ok ? '✓' : '!'}</span><span>${c.ok ? '' : html`<span class="sr-only">To do: </span>`}${c.text}</span></div>`)}`);
    for (const node of root.querySelectorAll('[data-err]')) {
      const msg = showErrors ? errors[node.dataset.err] || '' : '';
      node.textContent = msg;
      const input = root.querySelector(`[data-f="${node.dataset.err}"]`);
      if (input) { if (msg) input.setAttribute('aria-invalid', 'true'); else input.removeAttribute('aria-invalid'); }
    }
    return errors;
  }

  form.addEventListener('input', (e) => {
    const k = e.target.dataset.f;
    if (!k) return;
    f[k] = e.target.value;
    if (k === 'override') $('[data-ovr-help]', root).textContent = OVERRIDES[f.override].help;
    paintSide();
  });
  form.addEventListener('change', (e) => { if (e.target.dataset.f === 'override') { f.override = e.target.value; $('[data-ovr-help]', root).textContent = OVERRIDES[f.override].help; } });

  root.addEventListener('click', (e) => {
    const a = e.target.closest('[data-act]');
    if (a) { f.action = a.dataset.act; paintActions(); paintSide(); return; }
    const st = e.target.closest('[data-status]');
    if (st) { f.status = f.status === 'active' ? 'inactive' : 'active'; st.setAttribute('aria-checked', String(f.status === 'active')); return; }
    if (e.target.closest('[data-goimport]')) navigate('/import');
  });

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    showErrors = true;
    const errors = paintSide();
    const first = Object.keys(errors)[0];
    if (first) {
      const target = root.querySelector(`[data-f="${first === 'example' ? (f.exText.trim() ? 'exVal' : 'exText') : first}"]`);
      if (target) target.focus();
      $('[data-form-error]', root).textContent = `Fix ${Object.keys(errors).length === 1 ? 'the highlighted field' : 'the highlighted fields'} to save.`;
      return;
    }
    $('[data-form-error]', root).textContent = '';
    const body = {
      name: f.name.trim(), category: f.category.trim() || 'Custom AI Rules', description: f.description.trim(),
      detectors: [f.detector.trim()], placeholder: f.placeholder.trim(), llmPrompt: f.prompt.trim(),
      llmExamples: f.exText.trim() && f.exVal.trim() ? [{ text: f.exText.trim(), value: f.exVal.trim() }] : [],
      action: f.action, override: f.override, status: f.status
    };
    const btn = $('[data-save]', root);
    btn.disabled = true;
    btn.textContent = 'Saving…';
    try {
      const d = existing ? await api.patchPolicy(existing.id, body) : await api.createPolicy(body);
      saving = true;
      store.upsert(d.policy, d.version);
      toast(`${existing ? 'Saved' : 'Published'} "${d.policy.name}" · v${d.version}`);
      navigate(`/policies/${encodeURIComponent(d.policy.id)}`);
    } catch (err) {
      btn.disabled = false;
      btn.textContent = existing ? 'Save changes' : 'Save & publish';
      $('[data-form-error]', root).textContent = `Not saved: ${err.message}`;
    }
  });

  paintActions();
  paintSide();
  $('[data-f="name"]', root).focus();
}

export const title = 'Policy editor';
