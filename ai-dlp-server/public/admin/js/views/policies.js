import { api } from '../api.js';
import {
  html, mount, $, ACTIONS, ACTION_KEYS, OVERRIDES, OVERRIDE_KEYS, KINDS, actionBadge, kindPill,
  icon, toast, confirmDialog, download, timeAgo
} from '../ui.js';
import { views } from './index.js';

const KIND_TABS = [['all', 'All'], ['ai', 'AI rules'], ['custom', 'Custom'], ['pattern', 'Pattern & file']];

const matchesKind = (p, k) => k === 'all' || (k === 'ai' ? p.kind === 'ai' || p.kind === 'custom' : p.kind === k);

function matchesSearch(p, q) {
  if (!q) return true;
  const hay = [p.name, p.id, p.category, p.description, ...(p.detectors || [])].join(' ').toLowerCase();
  return q.toLowerCase().split(/\s+/).filter(Boolean).every((w) => hay.includes(w));
}

function detectorLine(p) {
  const d = p.detectors || [];
  return d.length > 3 ? `${d.slice(0, 3).join(' · ')} +${d.length - 3}` : d.join(' · ');
}

// Split an example sentence around its value for the before/after preview.
function exampleParts(ex) {
  if (!ex || !ex.text || !ex.value) return null;
  const i = ex.text.indexOf(ex.value);
  if (i === -1) return null;
  return { before: ex.text.slice(0, i), value: ex.value, after: ex.text.slice(i + ex.value.length) };
}

export const placeholderFor = (prefix) => `[${String(prefix || 'VALUE').toUpperCase()}_a91f0e]`;

export async function render(root, ctx) {
  const { store, route } = ctx;
  const state = {
    kind: KIND_TABS.some(([k]) => k === route.query.kind) ? route.query.kind : 'all',
    q: route.query.q || '',
    selected: route.params.id || null,
    busy: new Set()
  };

  const hashFor = () => {
    const qs = new URLSearchParams();
    if (state.kind !== 'all') qs.set('kind', state.kind);
    if (state.q) qs.set('q', state.q);
    const s = qs.toString();
    return `#/policies${state.selected ? '/' + encodeURIComponent(state.selected) : ''}${s ? '?' + s : ''}`;
  };

  mount(root, html`
    <div class="page">
      <div class="page-head">
        <div>
          <h1>Policies</h1>
          <p>Built-in detectors and custom AI rules. Every change publishes a new version that endpoints pick up on their next scan.</p>
        </div>
        <div class="actions">
          <button type="button" class="btn" data-export>${icon.download(16)}Export JSON</button>
          ${views.import ? html`<a class="btn" href="#/import">${icon.upload(16)}Import pack</a>` : ''}
          ${views.editor ? html`<a class="btn primary" href="#/policies/new">${icon.plus(16)}New policy</a>` : ''}
        </div>
      </div>
      <div class="row">
        <div class="seg" role="group" aria-label="Filter by type" data-tabs></div>
        <label class="search">${icon.search(16)}<span class="sr-only">Search policies</span>
          <input type="search" placeholder="Search name, detector or ID" value="${state.q}" data-search></label>
        <span class="subtle push" data-count></span>
      </div>
      <div class="split">
        <section class="card main" aria-label="Policy list" data-table></section>
        <aside class="card side detail" aria-label="Policy details" data-detail></aside>
      </div>
    </div>`);
  const tabsEl = $('[data-tabs]', root);
  const tableEl = $('[data-table]', root);
  const detailEl = $('[data-detail]', root);
  const countEl = $('[data-count]', root);

  function paintTabs() {
    mount(tabsEl, html`${KIND_TABS.map(([k, label]) => html`
      <button type="button" data-kind="${k}" aria-pressed="${String(state.kind === k)}">${label}
        <span class="n">${store.policies.filter((p) => matchesKind(p, k)).length}</span></button>`)}`);
  }

  function visible() {
    return store.policies.filter((p) => matchesKind(p, state.kind) && matchesSearch(p, state.q));
  }

  function paintTable() {
    if (!store.loaded) {
      if (store.error) {
        mount(tableEl, html`<div class="state err"><b>Policies did not load</b><span>${store.error.message}</span>
          <button type="button" class="btn" data-retry>Retry</button></div>`);
      } else {
        mount(tableEl, html`<div class="card-pad stack">${[1, 2, 3, 4, 5, 6].map(() => html`<span class="skeleton"></span>`)}</div>`);
      }
      countEl.textContent = '';
      return;
    }
    const rows = visible();
    countEl.textContent = `${rows.length} of ${store.policies.length} policies`;
    if (!rows.length) {
      mount(tableEl, html`<div class="state"><b>No policies match</b><span>Try another filter or search term.</span>
        <button type="button" class="btn" data-clear>Clear filters</button></div>`);
      return;
    }
    mount(tableEl, html`
      <div class="table-wrap"><table class="data">
        <thead><tr>
          <th scope="col">On</th><th scope="col">Policy</th><th scope="col">Category</th>
          <th scope="col">Action</th><th scope="col">Override</th>
        </tr></thead>
        <tbody>${rows.map((p) => {
          const on = p.status === 'active';
          return html`<tr class="clickable ${on ? '' : 'off'} ${p.id === state.selected ? 'selected' : ''}" data-row="${p.id}">
            <td><span class="switch-hit"><button type="button" class="switch" role="switch" aria-checked="${String(on)}"
              aria-label="${on ? 'Disable' : 'Enable'} ${p.name}" data-toggle="${p.id}" ${state.busy.has(p.id) ? 'disabled' : ''}></button></span></td>
            <td>
              <div class="cell-title"><a class="name" href="#/policies/${encodeURIComponent(p.id)}" data-select="${p.id}">${p.name}</a>
                ${kindPill(p.kind)}${p.modified ? html`<span class="pill modified">Modified</span>` : ''}</div>
              <div class="cell-sub">${detectorLine(p)}</div>
            </td>
            <td class="muted">${p.category}</td>
            <td>${actionBadge(p.action)}</td>
            <td class="muted nowrap">${(OVERRIDES[p.override] || OVERRIDES.never).label}</td>
          </tr>`;
        })}</tbody>
      </table></div>`);
  }

  function paintDetail() {
    const p = store.policies.find((x) => x.id === state.selected);
    if (!p) {
      mount(detailEl, html`<div class="state"><b>Select a policy</b><span>See what it detects and change how it's enforced.</span></div>`);
      return;
    }
    const on = p.status === 'active';
    const busy = state.busy.has(p.id);
    const ex = exampleParts((p.llmExamples || [])[0]);
    const changed = p.updatedAt
      ? `v${p.updatedInVersion} · ${p.updatedBy} · ${timeAgo(p.updatedAt)}`
      : (p.custom ? 'Not recorded' : 'Never changed (shipped default)');
    mount(detailEl, html`
      <section class="stack">
        <div class="row">${kindPill(p.kind)}<span class="mono subtle">${p.id}</span>${p.modified ? html`<span class="pill modified">Modified</span>` : ''}</div>
        <h2>${p.name}</h2>
        <p class="desc">${p.description || ''}</p>
        <div class="row">
          <button type="button" class="switch" role="switch" aria-checked="${String(on)}" aria-label="Policy enabled" data-toggle="${p.id}" ${busy ? 'disabled' : ''}></button>
          <span class="k">${on ? 'Enforcing on all endpoints' : 'Paused, not enforced'}</span>
        </div>
      </section>
      <section class="stack-lg">
        <div class="stack">
          <div class="k" id="act-label">When detected</div>
          <div class="seg fill" role="group" aria-labelledby="act-label">
            ${ACTION_KEYS.map((a) => html`<button type="button" data-action="${a}" aria-pressed="${String(p.action === a)}" ${busy ? 'disabled' : ''}>${ACTIONS[a].label}</button>`)}
          </div>
          <div class="muted">${ACTIONS[p.action] ? ACTIONS[p.action].help : ''}</div>
        </div>
        <div class="stack">
          <div class="k" id="ovr-label">User override</div>
          <div class="seg fill" role="group" aria-labelledby="ovr-label">
            ${OVERRIDE_KEYS.map((o) => html`<button type="button" data-override="${o}" aria-pressed="${String(p.override === o)}" ${busy ? 'disabled' : ''}>${OVERRIDES[o].label}</button>`)}
          </div>
          <div class="muted">${(OVERRIDES[p.override] || OVERRIDES.never).help}</div>
        </div>
        ${p.modified && p.defaults ? html`<div class="banner warn">Default: ${ACTIONS[p.defaults.action].label} · override ${OVERRIDES[p.defaults.override].label.toLowerCase()} · ${p.defaults.status === 'active' ? 'enabled' : 'paused'}</div>` : ''}
        <div class="stack">
          <div class="k">Detectors</div>
          <div class="row">${(p.detectors || []).map((d) => html`<span class="tok">${d}</span>`)}</div>
          ${p.placeholder ? html`<div class="hint">Replaced with <span class="tok ph">${placeholderFor(p.placeholder)}</span></div>` : ''}
        </div>
        ${p.llmPrompt ? html`
          <div class="stack">
            <div class="row between"><div class="k">Ollama instruction</div><span class="hint">Sent in the system prompt</span></div>
            <div class="box">${p.llmPrompt}</div>
            ${ex ? html`<div class="box dashed stack">
              <div class="hint">Example · before → after</div>
              <div>${ex.before}<mark class="hl">${ex.value}</mark>${ex.after}</div>
              <div>${ex.before}<span class="tok ph">${placeholderFor(p.placeholder)}</span>${ex.after}</div>
            </div>` : ''}
          </div>` : ''}
        <dl class="meta">
          <dt>Category</dt><dd>${p.category}</dd>
          <dt>Engine</dt><dd>${(KINDS[p.kind] || KINDS.pattern).engine}</dd>
          <dt>Last changed</dt><dd>${changed}</dd>
        </dl>
      </section>
      <section class="detail-foot">
        ${p.custom ? html`
          ${views.editor ? html`<a class="btn" href="#/policies/${encodeURIComponent(p.id)}/edit">Edit rule</a>` : ''}
          <button type="button" class="btn danger" data-delete>Delete</button>`
        : html`<button type="button" class="btn" data-reset ${p.modified && !busy ? '' : 'disabled'} title="${p.modified ? '' : 'Already at its default'}">Reset to default</button>`}
        <span class="note">Changes save instantly</span>
      </section>`);
  }

  const paint = () => { paintTabs(); paintTable(); paintDetail(); };

  async function patch(id, change, what) {
    if (state.busy.has(id)) return;
    state.busy.add(id);
    paintTable(); paintDetail();
    try {
      const d = await api.patchPolicy(id, change);
      state.busy.delete(id);
      store.upsert(d.policy, d.version);
      toast(d.changed ? `${what} · saved as v${d.version}` : 'No change');
    } catch (err) {
      state.busy.delete(id);
      paint();
      toast(`Not saved: ${err.message}`, { error: true });
    }
  }

  function select(id) {
    state.selected = id;
    history.pushState(null, '', hashFor());
    paintTable(); paintDetail();
  }

  root.addEventListener('click', async (e) => {
    const t = e.target;
    const toggle = t.closest('[data-toggle]');
    if (toggle) {
      e.preventDefault();
      e.stopPropagation();
      const p = store.policies.find((x) => x.id === toggle.dataset.toggle);
      if (!p) return;
      const next = p.status === 'active' ? 'inactive' : 'active';
      toggle.setAttribute('aria-checked', String(next === 'active'));
      return patch(p.id, { status: next }, `${p.name} ${next === 'active' ? 'enabled' : 'paused'}`);
    }
    const kindBtn = t.closest('[data-kind]');
    if (kindBtn) {
      state.kind = kindBtn.dataset.kind;
      history.replaceState(null, '', hashFor());
      paintTabs(); paintTable();
      return;
    }
    const sel = t.closest('[data-select]');
    if (sel) { e.preventDefault(); return select(sel.dataset.select); }
    const row = t.closest('[data-row]');
    if (row && !t.closest('a, button, input')) return select(row.dataset.row);

    const p = store.policies.find((x) => x.id === state.selected);
    const actBtn = t.closest('[data-action]');
    if (actBtn && p && actBtn.dataset.action !== p.action) {
      return patch(p.id, { action: actBtn.dataset.action }, `${p.name}: ${ACTIONS[actBtn.dataset.action].label}`);
    }
    const ovrBtn = t.closest('[data-override]');
    if (ovrBtn && p && ovrBtn.dataset.override !== p.override) {
      return patch(p.id, { override: ovrBtn.dataset.override }, `${p.name}: override ${OVERRIDES[ovrBtn.dataset.override].label.toLowerCase()}`);
    }
    if (t.closest('[data-reset]') && p) {
      const ok = await confirmDialog({ title: 'Reset to default?', confirm: 'Reset',
        body: `${p.name} goes back to ${ACTIONS[p.defaults.action].label}, override ${OVERRIDES[p.defaults.override].label.toLowerCase()}, ${p.defaults.status === 'active' ? 'enabled' : 'paused'}.` });
      if (!ok) return;
      try {
        const d = await api.resetPolicy(p.id);
        store.upsert(d.policy, d.version);
        toast(d.changed ? `${p.name} reset · saved as v${d.version}` : 'Already at its default');
      } catch (err) { toast(`Not reset: ${err.message}`, { error: true }); }
      return;
    }
    if (t.closest('[data-delete]') && p) {
      const ok = await confirmDialog({ title: `Delete "${p.name}"?`, danger: true, confirm: 'Delete policy',
        body: 'Endpoints stop enforcing this rule on their next scan. This cannot be undone; export the policies first if you may need it again.' });
      if (!ok) return;
      try {
        const d = await api.deletePolicy(p.id);
        state.selected = null;
        history.replaceState(null, '', hashFor());
        store.remove(p.id, d.version);
        toast(`Deleted ${p.name} · v${d.version}`);
      } catch (err) { toast(`Not deleted: ${err.message}`, { error: true }); }
      return;
    }
    if (t.closest('[data-export]')) {
      download(`aidlp-policies-v${store.version}.json`, JSON.stringify({ version: store.version, policies: store.policies }, null, 2));
      return;
    }
    if (t.closest('[data-clear]')) {
      state.kind = 'all'; state.q = '';
      $('[data-search]', root).value = '';
      history.replaceState(null, '', hashFor());
      paintTabs(); paintTable();
      return;
    }
    if (t.closest('[data-retry]')) {
      store.loadPolicies().catch(() => {});
    }
  });

  $('[data-search]', root).addEventListener('input', (e) => {
    state.q = e.target.value.trim();
    history.replaceState(null, '', hashFor());
    paintTable();
  });

  paint();
  if (!store.loaded) store.loadPolicies().catch(() => {});
  return store.onChange(paint);
}

export const title = 'Policies';
