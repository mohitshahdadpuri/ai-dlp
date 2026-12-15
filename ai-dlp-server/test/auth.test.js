'use strict';
// Console auth lockdown: sign-in, sessions, logout, rate limiting, CSRF,
// CORS and which routes are public vs admin-only.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const { startServer, login, loginCookie, api, ingest } = require('./helpers');

const post = (base, p, body, headers = {}) => fetch(base + p, {
  method: 'POST', headers: { 'Content-Type': 'application/json', ...headers }, body: JSON.stringify(body)
});

test('sign-in, verify and real logout', async (t) => {
  const srv = await startServer();
  t.after(() => srv.stop());

  await t.test('login issues a signed session with iat/exp/jti and an HttpOnly SameSite=Strict cookie', async () => {
    const res = await post(srv.base, '/api/admin/login', { username: 'admin', password: 'secret-pass-42' });
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.success, true);
    assert.equal(body.user, 'admin');
    assert.equal(body.adminTokenRequired, true);
    assert.ok(Date.parse(body.expiresAt) > Date.now());
    const payload = JSON.parse(Buffer.from(body.token.split('.')[0].replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString());
    assert.equal(payload.sub, 'admin');
    assert.ok(Number.isSafeInteger(payload.iat) && Number.isSafeInteger(payload.exp) && payload.exp > payload.iat);
    assert.match(payload.jti, /^[0-9a-f]{32}$/);
    assert.ok(!JSON.stringify(payload).includes('secret-pass-42'));
    const cookie = res.headers.get('set-cookie');
    assert.match(cookie, /^aidlp_admin_session=[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+;/);
    assert.match(cookie, /HttpOnly/);
    assert.match(cookie, /SameSite=Strict/);
    assert.match(cookie, /Path=\//);
    assert.doesNotMatch(cookie, /Secure/, 'plain-HTTP localhost dev gets a non-Secure cookie');
    assert.equal(res.headers.get('cache-control'), 'no-store');
  });

  await t.test('cookie is Secure behind HTTPS (x-forwarded-proto) and on Vercel-style deployments', async () => {
    const res = await post(srv.base, '/api/admin/login', { username: 'admin', password: 'secret-pass-42' }, { 'x-forwarded-proto': 'https' });
    assert.match(res.headers.get('set-cookie'), /; Secure/);
  });

  await t.test('two sessions get different jti values', async () => {
    const a = await login(srv.base);
    const b = await login(srv.base);
    assert.notEqual(a, b);
  });

  await t.test('wrong, empty or missing credentials are rejected', async () => {
    const bad = [
      { username: 'admin', password: 'wrong' },
      { username: 'root', password: 'secret-pass-42' },
      { username: '', password: 'secret-pass-42' },
      { username: '   ', password: 'secret-pass-42' },
      { password: 'secret-pass-42' },
      { username: 'admin', password: '' },
      { username: 'admin' },
      { token: 'secret-pass-42' },
      { username: ['admin'], password: ['secret-pass-42'] }
    ];
    const srv2 = await startServer({ AIDLP_LOGIN_MAX_ATTEMPTS: '100' });
    t.after(() => srv2.stop());
    for (const body of bad) {
      const r = await post(srv2.base, '/api/admin/login', body);
      assert.equal(r.status, 401, JSON.stringify(body));
      assert.equal(r.headers.get('set-cookie'), null);
      assert.equal((await r.json()).token, undefined);
    }
    // The username is trimmed, the password is not.
    assert.equal((await post(srv2.base, '/api/admin/login', { username: ' admin ', password: 'secret-pass-42' })).status, 200);
    assert.equal((await post(srv2.base, '/api/admin/login', { username: 'admin', password: ' secret-pass-42' })).status, 401);
  });

  await t.test('credential comparison is constant-time (crypto.timingSafeEqual)', () => {
    const src = fs.readFileSync(path.join(__dirname, '..', 'server.js'), 'utf8');
    const fn = src.slice(src.indexOf('function safeEqual'), src.indexOf('function safeEqual') + 400);
    assert.match(fn, /crypto\.timingSafeEqual/);
    assert.match(src, /const userOk = safeEqual\(user, ADMIN_USER\);\s*const passOk = safeEqual\(pass, ADMIN_PASS\);/);
    assert.doesNotMatch(src, /admin123/, 'no built-in password');
  });

  await t.test('verify reports the session for a header token and for a cookie', async () => {
    const token = await login(srv.base);
    const v1 = (await api(srv.base, token).get('/api/admin/verify')).json;
    assert.deepEqual([v1.authenticated, v1.user, v1.adminTokenRequired, v1.configured], [true, 'admin', true, true]);
    const { cookie } = await loginCookie(srv.base);
    const v2 = (await api(srv.base, null, { cookie }).get('/api/admin/verify')).json;
    assert.equal(v2.authenticated, true);
    assert.equal(v2.user, 'admin');
    const v3 = (await api(srv.base).get('/api/admin/verify')).json;
    assert.deepEqual([v3.authenticated, v3.user], [false, null]);
    assert.equal((await api(srv.base, 'nope.nope').get('/api/admin/verify')).json.authenticated, false);
  });

  await t.test('logout denylists the jti (header) so the same token stops working', async () => {
    const token = await login(srv.base);
    const a = api(srv.base, token);
    assert.equal((await a.get('/api/history')).status, 200);
    const out = await a.post('/api/admin/logout');
    assert.equal(out.status, 200);
    assert.equal(out.json.revoked, true);
    assert.match(out.headers.get('set-cookie'), /aidlp_admin_session=;.*Max-Age=0/);
    assert.equal((await a.get('/api/history')).status, 401);
    assert.equal((await a.get('/api/admin/verify')).json.authenticated, false);
  });

  await t.test('logout via cookie clears it and revokes it; the denylist survives a restart', async () => {
    const { cookie } = await loginCookie(srv.base);
    const c = api(srv.base, null, { cookie, origin: srv.base });
    assert.equal((await c.get('/api/stats')).status, 200);
    const crossSite = await api(srv.base, null, { cookie, origin: 'https://evil.example' }).post('/api/admin/logout');
    assert.equal(crossSite.status, 403, 'cross-origin logout refused');
    const out = await c.post('/api/admin/logout');
    assert.equal(out.json.revoked, true);
    assert.equal((await c.get('/api/stats')).status, 401);

    await srv.stop();
    const again = await startServer({}, { logDir: srv.logDir });
    t.after(() => again.stop());
    assert.equal((await api(again.base, null, { cookie }).get('/api/stats')).status, 401, 'revoked after restart');
    assert.equal((await api(again.base, await login(again.base)).get('/api/stats')).status, 200);
  });
});

test('per-IP login rate limit answers 429 with Retry-After', async (t) => {
  const srv = await startServer({ AIDLP_LOGIN_MAX_ATTEMPTS: '3', AIDLP_LOGIN_WINDOW_MS: '60000' });
  t.after(() => srv.stop());
  for (let i = 0; i < 3; i++) {
    assert.equal((await post(srv.base, '/api/admin/login', { username: 'admin', password: 'bad' + i })).status, 401);
  }
  const limited = await post(srv.base, '/api/admin/login', { username: 'admin', password: 'secret-pass-42' });
  assert.equal(limited.status, 429, 'even the right password is refused while limited');
  const retry = Number(limited.headers.get('retry-after'));
  assert.ok(retry >= 1 && retry <= 60, `Retry-After ${retry}`);
  assert.equal(limited.headers.get('set-cookie'), null);
});

test('a successful sign-in resets the failure count', async (t) => {
  const srv = await startServer({ AIDLP_LOGIN_MAX_ATTEMPTS: '2' });
  t.after(() => srv.stop());
  assert.equal((await post(srv.base, '/api/admin/login', { username: 'admin', password: 'bad' })).status, 401);
  await login(srv.base);
  assert.equal((await post(srv.base, '/api/admin/login', { username: 'admin', password: 'bad' })).status, 401);
  await login(srv.base);
});

test('fail closed: unconfigured credentials answer 503, never a default password', async (t) => {
  for (const missing of ['AIDLP_ADMIN_USER', 'AIDLP_ADMIN_PASS', 'AIDLP_SESSION_SECRET']) {
    const srv = await startServer({ [missing]: '' });
    t.after(() => srv.stop());
    for (const pw of ['admin123', 'secret-pass-42']) {
      const r = await post(srv.base, '/api/admin/login', { username: 'admin', password: pw });
      assert.equal(r.status, 503, `${missing} unset, password ${pw}`);
      assert.equal(r.headers.get('set-cookie'), null);
    }
    for (const [m, p] of [['get', '/api/history'], ['get', '/api/stats'], ['patch', '/api/policies/pol-device'], ['post', '/api/policies/validate']]) {
      const r = await api(srv.base)[m](p, {});
      assert.equal(r.status, 503, `${missing}: ${m} ${p}`);
      assert.equal(r.json.adminTokenRequired, true);
    }
    const v = (await api(srv.base).get('/api/admin/verify')).json;
    assert.deepEqual([v.authenticated, v.configured], [false, false]);
    // Endpoint routes keep working.
    assert.equal((await api(srv.base).get('/api/policies')).status, 200);
    assert.equal((await ingest(srv.base).post('/api/history', { type: 'scan', items: [] })).status, 200);
    assert.match(srv.output(), /Admin sign-in DISABLED/);
  }
});

test('the raw admin password is never accepted as a token', async (t) => {
  const srv = await startServer();
  t.after(() => srv.stop());
  const raw = api(srv.base, 'secret-pass-42');
  assert.equal((await raw.get('/api/history')).status, 401);
  assert.equal((await raw.patch('/api/policies/pol-device', { status: 'inactive' })).status, 401);
  assert.equal((await raw.get('/api/admin/verify')).json.authenticated, false);
  assert.equal((await api(srv.base, null, { headers: { Authorization: 'Bearer secret-pass-42' } }).get('/api/history')).status, 401);
  assert.equal((await api(srv.base, null, { cookie: 'aidlp_admin_session=secret-pass-42' }).get('/api/history')).status, 401);
});

test('optional AIDLP_ADMIN_TOKEN works only as the x-aidlp-admin-token header', async (t) => {
  const srv = await startServer({ AIDLP_ADMIN_TOKEN: 'automation-token-0123456789abcdef' });
  t.after(() => srv.stop());
  const tok = api(srv.base, 'automation-token-0123456789abcdef');
  assert.equal((await tok.get('/api/history')).status, 200);
  const r = await tok.patch('/api/policies/pol-device', { status: 'inactive' });
  assert.equal(r.status, 200);
  assert.equal(r.json.policy.updatedBy, 'admin');
  assert.equal((await post(srv.base, '/api/admin/login', { username: 'admin', password: 'automation-token-0123456789abcdef' })).status, 401,
    'not a sign-in password');
  assert.equal((await api(srv.base, 'automation-token-0123456789abcdeX').get('/api/history')).status, 401);
});

test('cookie sessions: same-origin check on mutations (CSRF)', async (t) => {
  const srv = await startServer();
  t.after(() => srv.stop());
  const { cookie } = await loginCookie(srv.base);

  // Reads need no Origin.
  assert.equal((await api(srv.base, null, { cookie }).get('/api/history')).status, 200);

  const patch = (opts) => api(srv.base, null, { cookie, ...opts }).patch('/api/policies/pol-device', { status: 'inactive' });
  assert.equal((await patch({})).status, 403, 'no Origin or Referer');
  assert.equal((await patch({ origin: 'https://evil.example' })).status, 403);
  assert.equal((await patch({ origin: 'null' })).status, 403);
  assert.equal((await patch({ origin: srv.base.replace('127.0.0.1', 'localhost') })).status, 403, 'different host');
  assert.equal((await patch({ headers: { Referer: 'https://evil.example/admin/' } })).status, 403);
  assert.equal((await patch({ headers: { Referer: srv.base + '/admin/#/policies' } })).status, 200, 'same-origin Referer');
  assert.equal((await patch({ origin: srv.base })).status, 200, 'same-origin Origin');
  assert.equal((await api(srv.base, null, { cookie, origin: 'https://evil.example' }).del('/api/history')).status, 403);

  // Header tokens are not ambient credentials, so they need no Origin.
  assert.equal((await api(srv.base, await login(srv.base)).patch('/api/policies/pol-device', { status: 'active' })).status, 200);
});

test('login refuses cross-origin web pages but allows the extension and non-browser clients', async (t) => {
  const srv = await startServer();
  t.after(() => srv.stop());
  const body = { username: 'admin', password: 'secret-pass-42' };
  assert.equal((await post(srv.base, '/api/admin/login', body, { Origin: 'https://evil.example' })).status, 403);
  assert.equal((await post(srv.base, '/api/admin/login', body, { Origin: srv.base })).status, 200);
  assert.equal((await post(srv.base, '/api/admin/login', body, { Origin: 'chrome-extension://abcdefghijklmnop' })).status, 200);
  assert.equal((await post(srv.base, '/api/admin/login', body)).status, 200);
});

test('CORS: * only on public endpoint routes; admin routes are same-origin', async (t) => {
  const srv = await startServer();
  t.after(() => srv.stop());
  const token = await login(srv.base);
  const origin = 'https://chat.example.com';
  const acao = async (method, p, headers = {}) => (await fetch(srv.base + p, { method, headers: { Origin: origin, ...headers } })).headers.get('access-control-allow-origin');

  assert.equal(await acao('GET', '/api/policies'), '*');
  assert.equal(await acao('GET', '/health'), '*');
  assert.equal(await acao('OPTIONS', '/api/history', { 'Access-Control-Request-Method': 'POST' }), '*');
  assert.equal(await acao('OPTIONS', '/api/file', { 'Access-Control-Request-Method': 'POST' }), '*');

  assert.equal(await acao('GET', '/api/history', { 'x-aidlp-admin-token': token }), null);
  assert.equal(await acao('GET', '/api/stats', { 'x-aidlp-admin-token': token }), null);
  assert.equal(await acao('GET', '/api/history/export.csv', { 'x-aidlp-admin-token': token }), null);
  assert.equal(await acao('OPTIONS', '/api/history', { 'Access-Control-Request-Method': 'DELETE' }), null);
  assert.equal(await acao('OPTIONS', '/api/policies/pol-device', { 'Access-Control-Request-Method': 'PATCH' }), null);
  assert.equal(await acao('OPTIONS', '/api/policies', { 'Access-Control-Request-Method': 'POST' }), null);
  assert.equal(await acao('OPTIONS', '/api/admin/login', { 'Access-Control-Request-Method': 'POST' }), null);
  assert.equal(await acao('GET', '/api/admin/verify'), null);
});

test('public vs admin routes', async (t) => {
  const srv = await startServer();
  t.after(() => srv.stop());
  const anon = api(srv.base);

  assert.equal((await anon.get('/health')).status, 200);
  const pol = await anon.get('/api/policies');
  assert.equal(pol.status, 200);
  assert.equal(pol.json.adminTokenRequired, true);
  assert.equal((await anon.post('/api/history', { type: 'scan', items: [] })).status, 401);
  assert.equal((await ingest(srv.base).post('/api/history', { type: 'scan', items: [] })).status, 200);
  // POST /api/file stays open (it only answers 400 here because no file was sent).
  assert.notEqual((await anon.post('/api/file', {})).status, 401);
  assert.equal((await anon.get('/api/admin/verify')).status, 200);

  const adminOnly = [
    ['get', '/api/history'], ['get', '/api/history/export.csv'], ['get', '/api/stats'], ['del', '/api/history'],
    ['post', '/api/policies'], ['patch', '/api/policies/pol-device'], ['del', '/api/policies/pol-device'],
    ['post', '/api/policies/upload'], ['post', '/api/policies/validate'], ['post', '/api/policies/pol-device/reset']
  ];
  for (const [m, p] of adminOnly) assert.equal((await anon[m](p, {})).status, 401, `${m} ${p}`);
});

test('/api/text is gone: raw prompt text never reaches the server', async (t) => {
  const srv = await startServer();
  t.after(() => srv.stop());
  const r = await api(srv.base, await login(srv.base)).post('/api/text', { tool: 'chatgpt', text: 'mail me at a@b.co' });
  assert.equal(r.status, 404);
  assert.ok(!fs.existsSync(path.join(srv.logDir, 'text.log')));
});

test('/api/file checks the name only and never reports a clean scan', async (t) => {
  const srv = await startServer();
  t.after(() => srv.stop());
  const upload = async (name) => {
    const fd = new FormData();
    fd.append('file', new Blob(['hello']), name);
    const res = await fetch(srv.base + '/api/file', { method: 'POST', body: fd });
    return { status: res.status, json: await res.json() };
  };

  const blocked = await upload('payload.exe ');
  assert.equal(blocked.status, 400);
  assert.equal(blocked.json.reason, 'blocked-extension');

  // Over the 20 MB limit: a clear 413, not a bare 500, and never "clean".
  const bigFd = new FormData();
  bigFd.append('file', new Blob([Buffer.alloc(20 * 1024 * 1024 + 1)]), 'big.txt');
  const bigRes = await fetch(srv.base + '/api/file', { method: 'POST', body: bigFd });
  const big = await bigRes.json();
  assert.equal(bigRes.status, 413);
  assert.equal(big.reason, 'too-large');
  assert.equal(big.scanned, false);
  assert.match(big.message, /20 MB/);

  const ok = await upload('notes.txt');
  assert.equal(ok.status, 200);
  assert.equal(ok.json.danger, false);
  assert.equal(ok.json.scanned, false, 'a name check is never reported as a clean scan');

  const health = await api(srv.base).get('/health');
  assert.equal(health.json.scanner.available, false);
});

test('the console shell is never cached and carries the CSP', async (t) => {
  const srv = await startServer();
  t.after(() => srv.stop());
  for (const p of ['/admin/', '/admin/index.html']) {
    const r = await fetch(srv.base + p);
    assert.equal(r.headers.get('cache-control'), 'no-store', p);
    assert.match(r.headers.get('content-security-policy'), /default-src 'self'.*frame-ancestors 'none'/, p);
  }
});

test('vercel.json sends CSP and no-store for /admin and /admin/', () => {
  const cfg = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'vercel.json'), 'utf8'));
  const headersFor = (source) => Object.fromEntries(cfg.headers.filter((h) => h.source === source).flatMap((h) => h.headers.map((x) => [x.key, x.value])));
  for (const source of ['/admin', '/admin/', '/admin/index.html']) {
    const h = headersFor(source);
    assert.equal(h['Cache-Control'], 'no-store', source);
    assert.match(h['Content-Security-Policy'] || '', /default-src 'self'/, source);
    assert.match(h['Content-Security-Policy'] || '', /frame-ancestors 'none'/, source);
  }
});
