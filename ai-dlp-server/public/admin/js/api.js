// Talks to the policy server (same origin). The admin session lives in an
// HttpOnly cookie the server sets at sign-in; this module never sees the token.
// Any 401 from an admin API sends the browser to the sign-in screen.

export class ApiError extends Error {
  constructor(status, message, data) { super(message); this.status = status; this.data = data; }
}

// Called on a 401 so the app can show the sign-in screen. Set by app.js.
let onUnauthorized = null;
export function setUnauthorizedHandler(fn) { onUnauthorized = fn; }

export async function request(method, path, body, { as = 'json', auth = true } = {}) {
  const headers = {};
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  let res;
  try {
    res = await fetch(path, {
      method, headers, body: body === undefined ? undefined : JSON.stringify(body),
      cache: 'no-store', credentials: 'same-origin'
    });
  } catch (err) {
    throw new ApiError(0, 'Cannot reach the policy server. Check that it is running.');
  }
  if (res.status === 401 && auth && onUnauthorized) onUnauthorized();
  if (as === 'text' && res.ok) return res.text();
  const data = await res.json().catch(() => ({}));
  if (!res.ok || data.success === false) {
    throw new ApiError(res.status, data.message || `Request failed (HTTP ${res.status})`, data);
  }
  return data;
}

const qs = (params = {}) => {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== null && v !== '') p.set(k, v);
  const s = p.toString();
  return s ? `?${s}` : '';
};

export const api = {
  health: () => request('GET', '/health'),

  // Sign-in calls handle their own 401s (a wrong password is not a redirect).
  verify: () => request('GET', '/api/admin/verify', undefined, { auth: false }),
  login: (username, password) => request('POST', '/api/admin/login', { username, password }, { auth: false }),
  logout: () => request('POST', '/api/admin/logout', {}, { auth: false }),

  policies: () => request('GET', '/api/policies'),
  createPolicy: (body) => request('POST', '/api/policies', body),
  patchPolicy: (id, patch) => request('PATCH', `/api/policies/${encodeURIComponent(id)}`, patch),
  deletePolicy: (id) => request('DELETE', `/api/policies/${encodeURIComponent(id)}`),
  resetPolicy: (id) => request('POST', `/api/policies/${encodeURIComponent(id)}/reset`, {}),
  validatePack: (payload) => request('POST', '/api/policies/validate', payload),
  uploadPack: (payload) => request('POST', '/api/policies/upload', payload),

  history: (params) => request('GET', `/api/history${qs(params)}`),
  historyCsv: (params) => request('GET', `/api/history/export.csv${qs(params)}`, undefined, { as: 'text' }),
  clearHistory: () => request('DELETE', '/api/history'),
  stats: (window = '24h') => request('GET', `/api/stats${qs({ window })}`)
};
