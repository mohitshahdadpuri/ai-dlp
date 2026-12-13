'use strict';
// Browser E2E: sign-in gate, sidebar, Policies screen (filter, search, toggle,
// action/override, reset, delete), CSP and XSS safety.
const test = require('node:test');
const assert = require('node:assert/strict');
const { startServer, login, api } = require('../helpers');
const { launch, toast } = require('./console-helpers');

test('console: Policies screen', async (t) => {
  const srv = await startServer();
  t.after(() => srv.stop());
  const token = await login(srv.base);
  const admin = api(srv.base, token);
  const custom = (await admin.post('/api/policies', {
    name: '<img src=x onerror="window.__xss=1">Codenames', detectors: ['ProjectCodename'], action: 'replace',
    placeholder: 'CODENAME', llmPrompt: 'Internal project codenames',
    llmExamples: [{ text: 'Ship Project Orion in Q3.', value: 'Project Orion' }]
  })).json.policy;

  const { page, problems } = await launch(t);
  const policy = async (id) => (await api(srv.base).get('/api/policies')).json.policies.find((p) => p.id === id);

  await t.test('serves the console with a strict CSP', async () => {
    const res = await page.goto(`${srv.base}/admin/`);
    assert.match(res.headers()['content-security-policy'], /script-src 'self'; style-src 'self'/);
    assert.equal(res.headers()['cache-control'], 'no-store');
  });

  await t.test('asks for sign-in, then lands on the overview with the signed-in user and Sign out', async () => {
    await page.waitForSelector('[data-login]');
    assert.match(page.url(), /#\/login(\?|$)/, 'redirected to sign-in');
    assert.equal(await page.locator('.sidebar').count(), 0, 'no admin UI before sign-in');
    await page.fill('#login-user', 'admin');
    await page.fill('#login-pass', 'secret-pass-42');
    await page.click('[data-submit]');
    await page.waitForSelector('#view .page');
    assert.match(page.url(), /#\/overview$/, 'lands on the overview');
    assert.equal(await page.textContent('.sidebar [data-user]'), 'admin');
    assert.equal(await page.locator('[data-signout]').count(), 1);
    await page.click('.nav:has-text("Policies")');
    await page.waitForSelector('table.data tbody tr');
    assert.match(page.url(), /#\/policies$/);
  });

  await t.test('sidebar shows the live version and policy count', async () => {
    const v = (await api(srv.base).get('/api/policies')).json.version;
    assert.match(await page.textContent('[data-live]'), new RegExp(`Policy v${v} live`));
    assert.match(await page.textContent('.nav[aria-current="page"]'), /Policies\s*20/);
  });

  await t.test('names are rendered as text, never markup', async () => {
    assert.equal(await page.evaluate(() => window.__xss), undefined);
    assert.equal(await page.locator('table.data img').count(), 0);
    assert.ok(await page.locator('table.data', { hasText: '<img src=x' }).count());
  });

  await t.test('filters and search narrow the table and update the URL', async () => {
    await page.click('[data-kind="custom"]');
    assert.equal(await page.locator('table.data tbody tr').count(), 1);
    await page.click('[data-kind="ai"]');
    assert.equal(await page.locator('table.data tbody tr').count(), 10);
    assert.match(page.url(), /kind=ai/);
    await page.click('[data-kind="all"]');
    await page.fill('[data-search]', 'ifsc');
    assert.equal(await page.locator('table.data tbody tr').count(), 1);
    assert.match(await page.textContent('[data-count]'), /1 of 20/);
    await page.fill('[data-search]', 'zzzz');
    await page.waitForSelector('.state:has-text("No policies match")');
    await page.click('[data-clear]');
    assert.equal(await page.locator('table.data tbody tr').count(), 20);
  });

  await t.test('change action and override from the detail panel, then reset', async () => {
    await page.click('[data-row="pol-bank-routing"] td:nth-child(3)');
    await page.waitForSelector('[data-detail] h2:has-text("Bank branch codes")');
    assert.match(page.url(), /#\/policies\/pol-bank-routing/);
    assert.equal(await page.getAttribute('[data-action="warn"]', 'aria-pressed'), 'true');
    assert.equal(await page.isDisabled('[data-reset]'), true);

    await page.click('[data-action="block"]');
    await toast(page, /Bank branch codes: Block · saved as v/);
    await page.click('[data-override="never"]');
    await toast(page, /override never/);
    let p = await policy('pol-bank-routing');
    assert.equal(p.action, 'block');
    assert.equal(p.override, 'never');
    assert.equal(p.modified, true);
    assert.equal(p.updatedBy, 'admin');
    await page.waitForSelector('[data-row="pol-bank-routing"] .pill.modified');
    assert.match(await page.textContent('[data-detail]'), /Default: Warn · override allowed/);
    assert.match(await page.textContent('[data-detail] dl'), /v\d+ · admin · just now/);

    await page.click('[data-reset]');
    await page.click('dialog [data-ok]');
    await toast(page, /reset · saved as v/);
    p = await policy('pol-bank-routing');
    assert.equal(p.action, 'warn');
    assert.equal(p.modified, false);
  });

  await t.test('the switch pauses a policy and the version moves', async () => {
    const before = (await api(srv.base).get('/api/policies')).json.version;
    await page.click('[data-row="pol-device"] [data-toggle]');
    await toast(page, /Device identifiers paused/);
    assert.equal((await policy('pol-device')).status, 'inactive');
    assert.match(await page.textContent('[data-live]'), new RegExp(`v${before + 1} live`));
    assert.ok(await page.locator('[data-row="pol-device"].off').count());
  });

  await t.test('a failed save rolls back and says why', async () => {
    await page.route('**/api/policies/pol-tax-id', (r) => r.fulfill({ status: 500, contentType: 'application/json', body: '{"success":false,"message":"disk full"}' }));
    await page.click('[data-row="pol-tax-id"] [data-toggle]');
    await toast(page, /Not saved: disk full/);
    assert.equal(await page.getAttribute('[data-row="pol-tax-id"] [data-toggle]', 'aria-checked'), 'true');
    await page.unroute('**/api/policies/pol-tax-id');
  });

  await t.test('a custom rule shows its instruction and example, and can be deleted', async () => {
    await page.click(`[data-select="${custom.id}"]`);
    await page.waitForSelector('[data-detail] .box');
    const text = await page.textContent('[data-detail]');
    assert.match(text, /Internal project codenames/);
    assert.match(text, /\[CODENAME_a91f0e\]/);
    assert.equal(await page.locator('[data-detail] mark.hl', { hasText: 'Project Orion' }).count(), 1);
    await page.click('[data-delete]');
    await page.click('dialog button[value="cancel"]');
    assert.ok(await policy(custom.id), 'cancel keeps it');
    await page.click('[data-delete]');
    await page.click('dialog [data-ok]');
    await toast(page, /Deleted/);
    assert.equal(await policy(custom.id), undefined);
    await page.waitForSelector('[data-detail] .state:has-text("Select a policy")');
  });

  await t.test('works at phone width without horizontal scrolling', async () => {
    await page.setViewportSize({ width: 390, height: 844 });
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 390);
    await page.setViewportSize({ width: 1440, height: 1000 });
  });

  await t.test('no console errors or CSP violations', async () => {
    const real = problems.filter((m) => !/status of (401|403|500)/.test(m));
    assert.deepEqual(real, []);
  });
});
