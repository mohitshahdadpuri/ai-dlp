import { api } from '../api.js';
import { html, mount, $, ACTIONS, ACTION_KEYS, actionBadge, icon, toolName, eventName, clock, day } from '../ui.js';

const WINDOWS = [['24h', '24 h'], ['7d', '7 days'], ['30d', '30 days']];
const pct = (n, d) => (d ? Math.round((n / d) * 100) : 0);
const fmt = (n) => Number(n || 0).toLocaleString();

// What deserves an admin's attention, computed from the policy set and stats.
export function attentionItems(policies, stats) {
  const out = [];
  const paused = policies.filter((p) => p.status !== 'active');
  if (paused.length) {
    out.push({ tone: 'warn', glyph: '!', href: '#/policies',
      title: `${paused.length} ${paused.length === 1 ? 'policy' : 'policies'} paused`,
      body: paused.length === 1 ? `${paused[0].name} is not being enforced.` : `${paused.slice(0, 2).map((p) => p.name).join(', ')}${paused.length > 2 ? '…' : ''} are not being enforced.` });
  }
  const top = stats && stats.overrides && stats.overrides.topPolicies && stats.overrides.topPolicies[0];
  if (top && top.count >= 10) {
    const pol = policies.find((p) => p.id === top.policyId);
    const name = (pol && pol.name) || top.policyName || top.policyId;
    out.push({ tone: 'info', glyph: '↺', href: `#/audit?outcome=override&range=${stats.window}`,
      title: `${top.count} overrides on ${name}`, body: 'Review whether this rule is too broad for how people work.' });
  }
  const modified = policies.filter((p) => p.modified);
  if (modified.length) {
    out.push({ tone: 'info', glyph: '≠', href: '#/policies',
      title: `${modified.length} built-in ${modified.length === 1 ? 'policy differs' : 'policies differ'} from default`,
      body: 'Check the changes are intended. Each can be reset from its detail panel.' });
  }
  return out.slice(0, 3);
}

export async function render(root, ctx) {
  const { store } = ctx;
  const state = { window: WINDOWS.some(([w]) => w === ctx.route.query.window) ? ctx.route.query.window : '24h', stats: null, statsErr: null, recent: null, recentErr: null };
  let alive = true;

  mount(root, html`
    <div class="page">
      <div class="page-head">
        <div><h1>Overview</h1><p>Enforcement posture across every endpoint running the AI DLP extension.</p></div>
        <div class="actions">
          <div class="seg" role="group" aria-label="Time window" data-windows></div>
          <button type="button" class="btn" data-refresh>${icon.refresh(16)}Refresh</button>
          <a class="btn primary" href="#/policies/new">${icon.plus(16)}New policy</a>
        </div>
      </div>
      <section class="kpis" aria-label="Key figures" data-kpis></section>
      <div class="split">
        <section class="card card-pad main stack-lg" data-mix></section>
        <div class="side stack-lg">
          <section class="card card-pad" data-attention></section>
          <section class="card card-pad stack" data-top></section>
        </div>
      </div>
      <section class="card" data-recent></section>
    </div>`);

  const el = (k) => $(`[data-${k}]`, root);

  function paintWindows() {
    mount(el('windows'), html`${WINDOWS.map(([w, label]) => html`<button type="button" data-window="${w}" aria-pressed="${String(state.window === w)}">${label}</button>`)}`);
  }

  function paintKpis() {
    const ps = store.policies;
    const active = ps.filter((p) => p.status === 'active').length;
    const ai = ps.filter((p) => p.kind === 'ai').length;
    const custom = ps.filter((p) => p.kind === 'custom').length;
    const s = state.stats;
    const wl = WINDOWS.find(([w]) => w === state.window)[1];
    const dash = state.statsErr ? '—' : s ? null : '…';
    mount(el('kpis'), html`
      <div class="card kpi"><div class="k-label">Active policies</div>
        <div class="k-value"><b>${store.loaded ? active : '…'}</b><span>/ ${ps.length}</span></div>
        <div class="k-foot">${store.loaded ? `${ps.length - active} paused` : ''}</div></div>
      <div class="card kpi"><div class="k-label">AI (Ollama) rules</div>
        <div class="k-value"><b>${store.loaded ? ai + custom : '…'}</b></div>
        <div class="k-foot">${ai} built-in · ${custom} custom</div></div>
      <div class="card kpi"><div class="k-label">Findings, last ${wl}</div>
        <div class="k-value"><b>${dash || fmt(s.findings.total)}</b></div>
        <div class="k-foot">${s ? `in ${fmt(s.events.total)} events · ${fmt(s.events.byAction.block)} blocked` : state.statsErr ? state.statsErr.message : ''}</div></div>
      <div class="card kpi"><div class="k-label">User overrides, last ${wl}</div>
        <div class="k-value"><b>${dash || fmt(s.overrides.total)}</b></div>
        <div class="k-foot">${s ? `${fmt(s.overrides.withReason)} with a written reason` : ''}</div></div>`);
  }

  function paintMix() {
    const active = store.policies.filter((p) => p.status === 'active');
    const counts = Object.fromEntries(ACTION_KEYS.map((a) => [a, active.filter((p) => p.action === a).length]));
    const cats = new Map();
    for (const p of store.policies) cats.set(p.category, (cats.get(p.category) || 0) + 1);
    const catList = [...cats.entries()].sort((a, b) => b[1] - a[1]);
    const max = Math.max(1, ...catList.map((c) => c[1]));
    const label = ACTION_KEYS.filter((a) => counts[a]).map((a) => `${ACTIONS[a].label} ${counts[a]}`).join(', ');
    mount(el('mix'), html`
      <div class="card-head"><h2>Enforcement mix</h2><span class="sub">${active.length} active policies by action</span></div>
      <div class="stackbar" role="img" aria-label="${label || 'No active policies'}">
        ${ACTION_KEYS.filter((a) => counts[a]).map((a) => html`<span class="fill-${a}" data-flex="${counts[a]}"></span>`)}
      </div>
      <div class="legend">${ACTION_KEYS.map((a) => html`
        <div><div class="lab"><span class="sw fill-${a}"></span>${ACTIONS[a].label}</div>
        <div class="val">${counts[a]} <small>${pct(counts[a], active.length)}%</small></div></div>`)}
      </div>
      <div class="stack">
        <h3 class="k">Policies by category</h3>
        <div class="bars">${catList.map(([name, n]) => html`
          <div class="bar-row"><span class="muted">${name}</span><div class="track"><span data-w="${pct(n, max)}"></span></div><span class="num">${n}</span></div>`)}
        </div>
      </div>`);
  }

  function paintAttention() {
    const items = attentionItems(store.policies, state.stats);
    mount(el('attention'), html`
      <div class="card-head"><h2>Needs attention</h2></div>
      <div class="attention">${items.length ? items.map((a) => html`
        <a class="att" href="${a.href}"><span class="ic ${a.tone}" aria-hidden="true">${a.glyph}</span>
          <span><b>${a.title}</b><span class="d">${a.body}</span></span></a>`)
        : html`<div class="att"><span class="ic ok" aria-hidden="true">✓</span><span><b>Nothing needs attention</b><span class="d">All policies are enforcing as shipped.</span></span></div>`}
      </div>`);
  }

  function paintTop() {
    const s = state.stats;
    const top = s ? s.findings.topCategories : [];
    const max = Math.max(1, ...top.map((c) => c.count));
    mount(el('top'), html`
      <div class="card-head"><h2>Most detected</h2><span class="sub">${WINDOWS.find(([w]) => w === state.window)[1]}</span></div>
      ${!s ? html`<span class="skeleton"></span><span class="skeleton"></span>`
        : top.length ? html`<div class="bars">${top.slice(0, 6).map((c) => html`
            <div class="bar-row"><span class="mono">${c.category}</span><div class="track"><span data-w="${pct(c.count, max)}"></span></div><span class="num">${fmt(c.count)}</span></div>`)}</div>`
        : html`<span class="muted">No findings in this window.</span>`}`);
  }

  function paintRecent() {
    const head = html`<div class="card-pad card-head"><div><h2>Recent activity</h2>
      <p class="sub">Category counts only. Matched values never leave the endpoint.</p></div>
      <a href="#/audit">View audit log →</a></div>`;
    if (state.recentErr) {
      mount(el('recent'), html`${head}<div class="state err"><b>Activity did not load</b><span>${state.recentErr.message}</span></div>`);
      return;
    }
    if (!state.recent) { mount(el('recent'), html`${head}<div class="card-pad stack"><span class="skeleton"></span><span class="skeleton"></span></div>`); return; }
    if (!state.recent.length) {
      mount(el('recent'), html`${head}<div class="state"><b>No activity yet</b><span>Endpoint actions appear here as people use AI tools.</span></div>`);
      return;
    }
    mount(el('recent'), html`${head}<div class="table-wrap"><table class="data">
      <thead><tr><th scope="col">Time</th><th scope="col">Action</th><th scope="col">Where</th><th scope="col">Findings</th><th scope="col">Outcome</th></tr></thead>
      <tbody>${state.recent.map((e) => html`<tr>
        <td class="nowrap muted">${clock(e.at)} <span class="subtle">${day(e.at)}</span></td>
        <td>${actionBadge(e.action)}</td>
        <td>${toolName(e.tool)} <span class="subtle">· ${eventName(e.event)}</span></td>
        <td class="mono">${(e.items || []).map((i) => `${i.count}× ${i.category}`).join(' · ')}</td>
        <td class="muted">${e.status}</td></tr>`)}</tbody></table></div>`);
  }

  const paintPolicies = () => { if (!alive) return; paintKpis(); paintMix(); paintAttention(); };
  const paintAll = () => { paintWindows(); paintPolicies(); paintTop(); paintRecent(); };

  async function loadStats() {
    state.stats = null; state.statsErr = null;
    paintKpis(); paintTop();
    try { state.stats = await api.stats(state.window); } catch (err) { state.statsErr = err; }
    if (alive) { paintKpis(); paintTop(); paintAttention(); }
  }
  async function loadRecent() {
    try { state.recent = (await api.history({ limit: 6 })).entries; state.recentErr = null; } catch (err) { state.recentErr = err; }
    if (alive) paintRecent();
  }

  root.addEventListener('click', (e) => {
    const w = e.target.closest('[data-window]');
    if (w && w.dataset.window !== state.window) {
      state.window = w.dataset.window;
      history.replaceState(null, '', `#/overview${state.window === '24h' ? '' : '?window=' + state.window}`);
      paintWindows();
      loadStats();
    }
    if (e.target.closest('[data-refresh]')) {
      store.loadPolicies().catch(() => {});
      loadStats(); loadRecent();
    }
  });

  paintAll();
  loadStats();
  loadRecent();
  const off = store.onChange(paintPolicies);
  return () => { alive = false; off(); };
}

export const title = 'Overview';
