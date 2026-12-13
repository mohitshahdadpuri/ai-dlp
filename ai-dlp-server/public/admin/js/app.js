// Console entry: sign-in gate, hash router, app shell and the shared policy
// store. The admin session is an HttpOnly cookie; /api/admin/verify says
// whether it is still good.
import { api, setUnauthorizedHandler } from './api.js';
import { html, mount, icon, logo, timeAgo, $ } from './ui.js';
import { views, defaultRoute } from './views/index.js';
import { parseHash as parseRoute, safeNext } from './router.js';

const app = document.getElementById('app');

// ---- who is signed in ----
export const auth = { user: null, configured: true };

// ---- shared store: the policy set every view reads ----
const listeners = new Set();
export const store = {
  policies: [], version: null, versionUpdatedAt: null, loaded: false, error: null,
  async loadPolicies() {
    try {
      const d = await api.policies();
      Object.assign(this, { policies: d.policies || [], version: d.version, versionUpdatedAt: d.versionUpdatedAt || null, loaded: true, error: null });
    } catch (err) {
      this.error = err;
      throw err;
    } finally {
      listeners.forEach((fn) => fn());
    }
    return this;
  },
  // Apply one policy returned by a write, without refetching everything.
  upsert(policy, version) {
    const i = this.policies.findIndex((p) => p.id === policy.id);
    if (i === -1) this.policies.push(policy); else this.policies[i] = policy;
    if (version != null && version !== this.version) { this.version = version; this.versionUpdatedAt = policy.updatedAt || new Date().toISOString(); }
    listeners.forEach((fn) => fn());
  },
  remove(id, version) {
    this.policies = this.policies.filter((p) => p.id !== id);
    if (version != null) { this.version = version; this.versionUpdatedAt = new Date().toISOString(); }
    listeners.forEach((fn) => fn());
  },
  onChange(fn) { listeners.add(fn); return () => listeners.delete(fn); }
};

// ---- routing ----
export const parseHash = (hash = location.hash) => parseRoute(hash, views);

export function navigate(path, { replace = false } = {}) {
  const target = '#' + path;
  if (location.hash === target) return render();
  if (replace) { history.replaceState(null, '', target); render(); } else location.hash = target;
}

// A view can block navigation while it has unsaved changes.
let guard = null;
let lastHash = location.hash;
const ctxBase = { store, auth, navigate, setGuard: (fn) => { guard = fn; }, onSignedIn };

// The route to come back to after signing in: the current one, unless it is
// the sign-in screen itself.
function currentPath() {
  const r = parseHash();
  return r && r.name !== 'login' ? location.hash.replace(/^#/, '') : '';
}

function loginPath(next, reason) {
  const q = new URLSearchParams();
  if (next) q.set('next', next);
  if (reason) q.set('reason', reason);
  const s = q.toString();
  return '/login' + (s ? '?' + s : '');
}

async function onSignedIn(user) {
  auth.user = user;
  await store.loadPolicies().catch(() => {});
  const r = parseHash();
  navigate(safeNext(r && r.query.next, views, defaultRoute), { replace: true });
}

async function signOut() {
  try { await api.logout(); } catch (_) { /* the cookie is cleared server-side anyway */ }
  auth.user = null;
  Object.assign(store, { policies: [], version: null, versionUpdatedAt: null, loaded: false, error: null });
  guard = null;
  navigate('/login', { replace: true });
}

// Any admin API answering 401 means the session is gone (expired, revoked,
// secret rotated): back to sign-in, remembering where we were.
setUnauthorizedHandler(() => {
  const r = parseHash();
  if (r && r.name === 'login') return;
  auth.user = null;
  guard = null;
  navigate(loginPath(currentPath(), 'expired'), { replace: true });
});

const NAV = [
  { group: 'Monitor', items: [
    { view: 'overview', href: '#/overview', label: 'Overview', icon: icon.overview },
    { view: 'audit', href: '#/audit', label: 'Audit log', icon: icon.audit }
  ] },
  { group: 'Policy', items: [
    { view: 'policies', href: '#/policies', label: 'Policies', icon: icon.shield, count: true,
      match: (r) => r.name === 'policies' || (r.name === 'editor' && Boolean(r.params.id)) },
    { view: 'editor', href: '#/policies/new', label: 'New policy', icon: icon.plus, match: (r) => r.name === 'editor' && !r.params.id },
    { view: 'import', href: '#/import', label: 'Import pack', icon: icon.upload }
  ] }
];

function sidebar(route) {
  const groups = NAV.map((g) => ({ ...g, items: g.items.filter((i) => views[i.view]) })).filter((g) => g.items.length);
  const current = (i) => (i.match ? i.match(route) : route.name === i.view);
  const live = store.version == null ? null : store.version;
  return html`
    <nav class="sidebar" aria-label="Primary">
      <div class="brand">${logo()}<div><div class="brand-name">AI DLP</div><div class="brand-sub">Admin console</div></div></div>
      <div class="nav-groups">
        ${groups.map((g) => html`
          <div class="nav-group">
            <div class="nav-label">${g.group}</div>
            ${g.items.map((i) => html`<a class="nav" href="${i.href}" ${current(i) ? html`aria-current="page"` : ''}>${i.icon()}${i.label}${i.count && store.loaded ? html`<span class="count">${store.policies.length}</span>` : ''}</a>`)}
          </div>`)}
      </div>
      <div class="side-foot">
        <div class="who" data-who>
          <span class="avatar" aria-hidden="true">${(auth.user || '?').slice(0, 1).toUpperCase()}</span>
          <div class="who-text"><div class="who-label">Signed in as</div><div class="who-name" data-user>${auth.user || ''}</div></div>
        </div>
        <button type="button" class="btn signout" data-signout>${icon.logout(16)}Sign out</button>
        <div class="live" data-live>
          ${live == null
            ? html`<div class="live-title"><span class="dot off"></span>Policy status unknown</div><div class="live-sub">Could not load policies</div>`
            : html`<div class="live-title"><span class="dot"></span>Policy v${live} live</div>
                   <div class="live-sub">${store.versionUpdatedAt ? `Published ${timeAgo(store.versionUpdatedAt)}` : 'Shipped defaults'}</div>`}
        </div>
      </div>
    </nav>`;
}

let cleanup = null;
let shellRoute = null;
let shellKind = null; // 'app' (sidebar + content) or 'bare' (sign-in)

function paintSidebar(route) {
  const slot = $('#sidebar-slot');
  if (!slot) return;
  mount(slot, sidebar(route));
}

async function render() {
  const route = parseHash();
  if (!route) return navigate(auth.user ? defaultRoute : '/login', { replace: true });
  // Sign-in gate.
  if (route.name !== 'login' && !auth.user) return navigate(loginPath(currentPath()), { replace: true });
  if (route.name === 'login' && auth.user) return navigate(safeNext(route.query.next, views, defaultRoute), { replace: true });
  if (cleanup) { try { cleanup(); } catch (_) { /* view already gone */ } cleanup = null; }
  guard = null;
  const def = views[route.name];

  if (def.bare) {
    shellRoute = null;
    if (shellKind !== 'bare') {
      mount(app, html`<main class="login-wrap" id="view" tabindex="-1"></main>`);
      shellKind = 'bare';
    }
  } else {
    shellRoute = route;
    if (shellKind !== 'app') {
      mount(app, html`<button type="button" class="skip" data-skip>Skip to content</button>
        <div class="shell"><div id="sidebar-slot"></div><main class="content" id="view" tabindex="-1"></main></div>`);
      $('[data-skip]', app).addEventListener('click', () => focusHeading(true));
      shellKind = 'app';
    }
    paintSidebar(route);
  }
  const view = $('#view');
  document.title = `${def.title} · AI DLP Admin`;
  const ret = await def.render(view, { ...ctxBase, route });
  if (typeof ret === 'function') cleanup = ret;
  // After navigating, move focus to the new page's heading so keyboard and
  // screen reader users start at the top of what changed. Not on first load,
  // and not when the view already focused a form field.
  if (!def.bare && navigated && (document.activeElement === document.body || !view.contains(document.activeElement))) focusHeading();
  navigated = true;
}

let navigated = false;
function focusHeading(force = false) {
  const h = $('#view h1') || $('#view');
  if (!h) return;
  if (!h.hasAttribute('tabindex')) h.setAttribute('tabindex', '-1');
  if (force || document.activeElement !== h) h.focus({ preventScroll: !force });
}

store.onChange(() => { if (shellRoute) paintSidebar(shellRoute); });
setInterval(() => { if (shellRoute && $('[data-live]')) paintSidebar(shellRoute); }, 60000);

window.addEventListener('hashchange', () => {
  if (guard) {
    const msg = guard();
    if (msg && !window.confirm(msg)) { history.replaceState(null, '', lastHash); return; }
  }
  lastHash = location.hash;
  render();
});

app.addEventListener('click', (e) => {
  if (e.target.closest('[data-signout]')) signOut();
});

async function boot() {
  const v = await api.verify().catch(() => null);
  auth.user = v && v.authenticated ? v.user : null;
  auth.configured = !v || v.configured !== false;
  if (auth.user) await store.loadPolicies().catch(() => {});
  render();
}

boot();
