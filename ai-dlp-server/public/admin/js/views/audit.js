import { api } from '../api.js';
import { html, mount, $, actionBadge, icon, toast, confirmDialog, download, toolName, eventName, clock, day } from '../ui.js';

const OUTCOME_CHIPS = [['', 'All'], ['block', 'Blocked'], ['redact', 'Redacted'], ['replace', 'Replaced'], ['warn', 'Warned'], ['override', 'Overrides'], ['allow', 'Allowed']];
const RANGES = [['24h', 'Last 24 hours'], ['7d', 'Last 7 days'], ['30d', 'Last 30 days'], ['all', 'All time']];
const PAGE = 50;

export function auditParams(f) {
  const p = { limit: PAGE };
  if (f.outcome) p.outcome = f.outcome;
  if (f.tool) p.tool = f.tool;
  if (f.range && f.range !== 'all') p.range = f.range;
  return p;
}

const overridden = (e) => e.action === 'override' || (e.items || []).some((i) => i.overridden);
const reasons = (e) => (e.items || []).flatMap((i) => i.reasons || []).filter((r) => String(r).trim());

export async function render(root, ctx) {
  const q = ctx.route.query;
  const f = {
    outcome: OUTCOME_CHIPS.some(([k]) => k && k === q.outcome) ? q.outcome : '',
    tool: q.tool || '',
    range: RANGES.some(([k]) => k === q.range) ? q.range : '24h'
  };
  const state = { entries: [], total: 0, cursor: null, facets: null, loading: true, error: null, more: false };
  let seq = 0;
  let alive = true;

  mount(root, html`
    <div class="page">
      <div class="page-head">
        <div><h1>Audit log</h1><p>Every enforcement and override reported by endpoints, newest first.</p></div>
        <div class="actions">
          <button type="button" class="btn" data-csv>${icon.download(16)}Export CSV</button>
          <button type="button" class="btn danger" data-clearlog>Clear log…</button>
        </div>
      </div>
      <div class="banner info">${icon.lock(18)}<span>Only categories, counts and override reasons are stored. Matched values never leave the user's device.</span></div>
      <div class="row">
        <div class="chips" role="group" aria-label="Filter by outcome" data-chips></div>
        <div class="row push">
          <label><span class="sr-only">AI tool</span><select class="select" data-tool></select></label>
          <label><span class="sr-only">Time range</span><select class="select" data-range>${RANGES.map(([k, l]) => html`<option value="${k}" ${f.range === k ? 'selected' : ''}>${l}</option>`)}</select></label>
        </div>
      </div>
      <section class="card" data-table aria-live="polite"></section>
    </div>`);

  const syncUrl = () => {
    const s = new URLSearchParams();
    if (f.outcome) s.set('outcome', f.outcome);
    if (f.tool) s.set('tool', f.tool);
    if (f.range !== '24h') s.set('range', f.range);
    const str = s.toString();
    history.replaceState(null, '', `#/audit${str ? '?' + str : ''}`);
  };

  function paintFilters() {
    const o = (state.facets && state.facets.outcomes) || {};
    mount($('[data-chips]', root), html`${OUTCOME_CHIPS.map(([k, label]) => html`
      <button type="button" class="chip-btn" data-outcome="${k}" aria-pressed="${String(f.outcome === k)}">${label}
        ${state.facets ? html`<span class="n">${k ? o[k] || 0 : o.all || 0}</span>` : ''}</button>`)}`);
    const tools = (state.facets && state.facets.tools) || [];
    const opts = [...tools];
    if (f.tool && !opts.some((t) => t.tool === f.tool)) opts.push({ tool: f.tool, count: 0 });
    mount($('[data-tool]', root), html`<option value="">All AI tools</option>${opts.map((t) => html`<option value="${t.tool}" ${f.tool === t.tool ? 'selected' : ''}>${toolName(t.tool)} (${t.count})</option>`)}`);
  }

  function row(e) {
    const why = reasons(e);
    return html`<tr>
      <td class="nowrap"><div>${clock(e.at)}</div><div class="subtle">${day(e.at)}</div></td>
      <td>${actionBadge(e.action)}</td>
      <td><div>${toolName(e.tool)}</div><div class="subtle">${eventName(e.event)}</div></td>
      <td class="muted">${e.policyName || (e.policyId ? e.policyId : '—')}</td>
      <td class="mono">${(e.items || []).map((i) => `${i.count}× ${i.category}`).join(' · ') || '—'}</td>
      <td><div class="${overridden(e) ? 'outcome-override' : 'muted'}">${e.status}</div>
        ${why.map((r) => html`<div class="reason">“${r}”</div>`)}</td>
    </tr>`;
  }

  function paintTable() {
    const el = $('[data-table]', root);
    if (state.error) {
      mount(el, html`<div class="state err"><b>The audit log did not load</b><span>${state.error.message}</span><button type="button" class="btn" data-retry>Retry</button></div>`);
      return;
    }
    if (state.loading && !state.entries.length) {
      mount(el, html`<div class="card-pad stack">${[1, 2, 3, 4, 5].map(() => html`<span class="skeleton"></span>`)}</div>`);
      return;
    }
    if (!state.entries.length) {
      const filtered = f.outcome || f.tool || f.range !== 'all';
      mount(el, html`<div class="state"><b>${filtered ? 'No events match these filters' : 'No events yet'}</b>
        <span>${filtered ? 'Try a wider time range or another outcome.' : 'Endpoint actions appear here as people use AI tools.'}</span>
        ${filtered ? html`<button type="button" class="btn" data-reset-filters>Clear filters</button>` : ''}</div>`);
      return;
    }
    mount(el, html`
      <div class="table-wrap"><table class="data">
        <thead><tr><th scope="col">Time</th><th scope="col">Action</th><th scope="col">Where</th><th scope="col">Policy</th><th scope="col">Findings</th><th scope="col">Outcome</th></tr></thead>
        <tbody>${state.entries.map(row)}</tbody>
      </table></div>
      <div class="table-foot"><span data-shown>Showing ${state.entries.length} of ${state.total} ${state.total === 1 ? 'event' : 'events'}</span>
        ${state.cursor ? html`<button type="button" class="btn sm" data-more ${state.more ? 'disabled' : ''}>${state.more ? 'Loading…' : 'Load more'}</button>` : ''}</div>`);
  }

  async function load({ append = false } = {}) {
    const mine = ++seq;
    if (append) { state.more = true; } else { state.loading = true; state.error = null; state.entries = []; }
    paintTable();
    try {
      const params = auditParams(f);
      if (append && state.cursor) params.cursor = state.cursor;
      const d = await api.history(params);
      if (mine !== seq || !alive) return;
      state.entries = append ? state.entries.concat(d.entries) : d.entries;
      state.total = d.total; state.cursor = d.nextCursor; state.facets = d.facets;
    } catch (err) {
      if (mine !== seq || !alive) return;
      state.error = err;
    }
    state.loading = false; state.more = false;
    paintFilters();
    paintTable();
  }

  root.addEventListener('click', async (e) => {
    const chip = e.target.closest('[data-outcome]');
    if (chip) { f.outcome = chip.dataset.outcome; syncUrl(); paintFilters(); return load(); }
    if (e.target.closest('[data-more]')) return load({ append: true });
    if (e.target.closest('[data-retry]')) return load();
    if (e.target.closest('[data-reset-filters]')) {
      f.outcome = ''; f.tool = ''; f.range = 'all';
      $('[data-range]', root).value = 'all';
      syncUrl(); return load();
    }
    if (e.target.closest('[data-csv]')) {
      try {
        const p = auditParams(f); delete p.limit;
        const text = await api.historyCsv(p);
        download(`aidlp-audit-${new Date().toISOString().slice(0, 10)}.csv`, text, 'text/csv');
        toast('CSV downloaded');
      } catch (err) { toast(`Export failed: ${err.message}`, { error: true }); }
      return;
    }
    if (e.target.closest('[data-clearlog]')) {
      const ok = await confirmDialog({ title: 'Clear the audit log?', danger: true, confirm: 'Clear log', typed: 'CLEAR',
        body: 'This permanently deletes every event on the server for all endpoints. Export a CSV first if you need a record.' });
      if (!ok) return;
      try {
        const d = await api.clearHistory();
        toast(`Audit log cleared · ${d.cleared} events removed`);
        load();
      } catch (err) { toast(`Not cleared: ${err.message}`, { error: true }); }
    }
  });
  root.addEventListener('change', (e) => {
    if (e.target.matches('[data-tool]')) { f.tool = e.target.value; syncUrl(); load(); }
    if (e.target.matches('[data-range]')) { f.range = e.target.value; syncUrl(); load(); }
  });

  paintFilters();
  load();
  return () => { alive = false; };
}

export const title = 'Audit log';
