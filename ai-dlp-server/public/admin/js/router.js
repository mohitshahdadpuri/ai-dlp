// Hash routes. Pure, so it can be unit tested without a browser.
export const ROUTES = [
  [/^\/overview$/, 'overview'],
  [/^\/policies$/, 'policies'],
  [/^\/policies\/new$/, 'editor', () => ({ id: null })],
  [/^\/policies\/([^/]+)\/edit$/, 'editor', (m) => ({ id: decodeURIComponent(m[1]) })],
  [/^\/policies\/([^/]+)$/, 'policies', (m) => ({ id: decodeURIComponent(m[1]) })],
  [/^\/import$/, 'import'],
  [/^\/audit$/, 'audit'],
  [/^\/login$/, 'login']
];

// Returns { name, params, query, path } for a registered view, else null.
export function parseHash(hash, views) {
  const h = String(hash || '').replace(/^#/, '');
  const qi = h.indexOf('?');
  const path = qi === -1 ? h : h.slice(0, qi);
  const query = Object.fromEntries(new URLSearchParams(qi === -1 ? '' : h.slice(qi + 1)));
  for (const [re, name, params] of ROUTES) {
    const m = path.match(re);
    if (m && views[name]) {
      try {
        return { name, params: params ? params(m) : {}, query, path };
      } catch (_) {
        return null; // malformed %-escape in the id
      }
    }
  }
  return null;
}

// Where to go after signing in: only a registered, non-login route of this
// console (never an absolute URL), else the default.
export function safeNext(next, views, fallback = '/overview') {
  const n = String(next || '');
  if (!n.startsWith('/') || n.startsWith('//')) return fallback;
  const r = parseHash('#' + n, views);
  return r && r.name !== 'login' ? n : fallback;
}
