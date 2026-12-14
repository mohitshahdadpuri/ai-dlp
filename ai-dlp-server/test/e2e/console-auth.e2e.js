'use strict';
// Browser E2E: the console's sign-in gate. Wrong password, show/hide toggle,
// return to the requested screen, Sign out (server-side revoke) and a session
// that ends mid-use. Set AIDLP_SHOT_DIR to also save review screenshots.
const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('path');
const fs = require('fs');
const { startServer, login, api, ingest } = require('../helpers');
const { launch } = require('./console-helpers');

const SHOTS = process.env.AIDLP_SHOT_DIR || null;
async function shot(page, name) {
  if (!SHOTS) return;
  fs.mkdirSync(SHOTS, { recursive: true });
  await page.mouse.move(0, 0);
  // Grow the viewport to the page height so the sticky full-height sidebar
  // is captured as it looks on a tall screen, then restore it.
  const vp = page.viewportSize();
  const height = await page.evaluate(() => document.documentElement.scrollHeight);
  if (height > vp.height) await page.setViewportSize({ width: vp.width, height });
  await page.waitForTimeout(250);
  await page.screenshot({ path: path.join(SHOTS, name) });
  if (height > vp.height) await page.setViewportSize(vp);
}

test('console sign-in gate', async (t) => {
  const srv = await startServer();
  t.after(() => srv.stop());
  const admin = api(srv.base, await login(srv.base));
  for (let i = 0; i < 9; i++) {
    await ingest(srv.base).post('/api/history', { type: i % 2 ? 'redaction' : 'block', action: i % 2 ? 'redact' : 'block',
      status: i % 2 ? 'Redacted and sent' : 'Blocked', tool: ['chatgpt', 'gemini', 'claude'][i % 3], event: 'submit',
      policyId: i % 2 ? 'pol-contact' : 'pol-secrets-creds', at: Date.now() - i * 9 * 60e3,
      items: [{ category: i % 2 ? 'EMAIL' : 'CredentialsAndSecrets', count: 1 + (i % 3) }] });
  }
  await admin.patch('/api/policies/pol-device', { status: 'inactive' });

  const { context, page, problems } = await launch(t, { width: 1440, height: 900 }, SHOTS ? { deviceScaleFactor: 2 } : {});
  const apiCalls = [];
  page.on('response', (r) => { const u = new URL(r.url()); if (u.pathname.startsWith('/api/')) apiCalls.push(`${u.pathname} ${r.status()}`); });

  await t.test('a deep link asks for sign-in and remembers where it was going', async () => {
    await page.goto(`${srv.base}/admin/#/audit?outcome=block`);
    await page.waitForSelector('[data-login]');
    const u = new URL(page.url());
    assert.equal(u.hash, '#/login?next=%2Faudit%3Foutcome%3Dblock');
    assert.equal(await page.locator('.sidebar').count(), 0);
    assert.ok(!apiCalls.some((c) => /^\/api\/(history|stats)/.test(c)), 'no admin data requested before sign-in: ' + apiCalls.join());
    await shot(page, '01-login.png');
  });

  await t.test('a wrong password shows an assertive error and keeps focus in the form', async () => {
    await page.fill('#login-user', 'admin');
    await page.fill('#login-pass', 'not-the-password');
    await page.click('[data-submit]');
    await page.waitForFunction(() => /Incorrect username or password/.test(document.querySelector('[data-error]').textContent));
    assert.equal(await page.evaluate(() => document.activeElement.id), 'login-pass');
    assert.equal(await page.inputValue('#login-pass'), '', 'password cleared');
    assert.equal(await page.getAttribute('#login-pass', 'aria-invalid'), 'true');
    assert.equal(await page.getAttribute('#login-pass', 'aria-describedby'), 'login-error');
    await page.fill('#login-pass', 'secret-pass-42');
    await shot(page, '02-login-error.png');
  });

  await t.test('show/hide password toggle', async () => {
    assert.equal(await page.getAttribute('#login-pass', 'type'), 'password');
    await page.click('[data-toggle]');
    assert.equal(await page.getAttribute('#login-pass', 'type'), 'text');
    assert.equal(await page.getAttribute('[data-toggle]', 'aria-pressed'), 'true');
    assert.equal(await page.evaluate(() => document.activeElement.id), 'login-pass');
    await page.click('[data-toggle]');
    assert.equal(await page.getAttribute('#login-pass', 'type'), 'password');
    assert.equal(await page.getAttribute('[data-toggle]', 'aria-pressed'), 'false');
  });

  await t.test('signing in returns to the requested screen; the cookie is HttpOnly', async () => {
    await page.click('[data-submit]');
    await page.waitForSelector('[data-table] table');
    assert.match(page.url(), /#\/audit\?outcome=block$/);
    assert.equal(await page.textContent('.sidebar [data-user]'), 'admin');
    const cookies = await context.cookies();
    const c = cookies.find((x) => x.name === 'aidlp_admin_session');
    assert.ok(c, 'session cookie set');
    assert.equal(c.httpOnly, true);
    assert.equal(c.sameSite, 'Strict');
    assert.equal(await page.evaluate(() => document.cookie), '', 'not readable from script');
    assert.equal(await page.evaluate(() => JSON.stringify(localStorage) + JSON.stringify(sessionStorage)), '{}{}', 'no token stored');
  });

  await t.test('the dashboard loads with the signed-in user and Sign out', async () => {
    await page.click('.nav:has-text("Overview")');
    await page.waitForSelector('[data-recent] table');
    await page.waitForSelector('[data-kpis]');
    assert.match(await page.textContent('[data-who]'), /Signed in as\s*admin/);
    assert.equal(await page.locator('[data-signout]').count(), 1);
    await shot(page, '03-dashboard-signed-in.png');
  });

  await t.test('visiting #/login while signed in goes to the overview', async () => {
    await page.goto(`${srv.base}/admin/#/login?next=https://evil.example`);
    await page.waitForSelector('[data-recent] table');
    assert.match(page.url(), /#\/overview$/, 'external next is ignored');
  });

  await t.test('Sign out revokes the session on the server', async () => {
    const before = (await context.cookies()).find((x) => x.name === 'aidlp_admin_session').value;
    await page.click('[data-signout]');
    await page.waitForSelector('[data-login]');
    assert.match(page.url(), /#\/login$/);
    assert.equal((await context.cookies()).find((x) => x.name === 'aidlp_admin_session'), undefined, 'cookie cleared');
    const replay = await api(srv.base, null, { cookie: `aidlp_admin_session=${before}` }).get('/api/stats');
    assert.equal(replay.status, 401, 'old cookie no longer works');
    await page.goto(`${srv.base}/admin/#/policies`);
    await page.waitForSelector('[data-login]');
  });

  await t.test('a session that ends mid-use sends the user back to sign-in', async () => {
    await page.fill('#login-user', 'admin');
    await page.fill('#login-pass', 'secret-pass-42');
    await page.click('[data-submit]');
    await page.waitForSelector('table.data tbody tr');
    await context.clearCookies();
    await page.click('.nav:has-text("Audit log")');
    await page.waitForSelector('[data-login]');
    const u = new URL(page.url());
    assert.match(u.hash, /^#\/login\?next=%2Faudit&reason=expired$/);
    assert.match(await page.textContent('.login-card'), /Your session ended/);
  });

  await t.test('phone layout of the sign-in screen', async () => {
    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto(`${srv.base}/admin/#/login`);
    await page.waitForSelector('[data-login]');
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 390);
  });

  await t.test('no console errors or CSP violations', () => {
    // The expected 401s from the wrong password and the ended session are
    // logged by the browser as failed resources; anything else is a problem.
    assert.deepEqual(problems.filter((p) => !/401 \(Unauthorized\)/.test(p)), []);
  });
});

test('console explains when sign-in is not configured', async (t) => {
  const srv = await startServer({ AIDLP_SESSION_SECRET: '' });
  t.after(() => srv.stop());
  const { page } = await launch(t, { width: 1440, height: 900 });
  await page.goto(`${srv.base}/admin/`);
  await page.waitForSelector('[data-unconfigured]');
  await page.fill('#login-user', 'admin');
  await page.fill('#login-pass', 'secret-pass-42');
  await page.click('[data-submit]');
  await page.waitForFunction(() => /not configured/.test(document.querySelector('[data-error]').textContent));
});
