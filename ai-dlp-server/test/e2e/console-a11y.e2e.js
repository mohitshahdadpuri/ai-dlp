'use strict';
// Accessibility: axe-core scan of every screen (WCAG 2.x A/AA), keyboard
// basics, phone layout, fonts served locally, and the old URLs redirect.
const test = require('node:test');
const assert = require('node:assert/strict');
const { chromium } = require('playwright');
const { signIn } = require('./console-helpers');
const { startServer, login, api, ingest } = require('../helpers');

const AXE = require.resolve('axe-core/axe.min.js');

async function axe(page) {
  await page.addScriptTag({ path: AXE });
  return page.evaluate(async () => {
    const r = await window.axe.run(document, { runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'] } });
    return r.violations.map((v) => ({ id: v.id, impact: v.impact, nodes: v.nodes.slice(0, 3).map((n) => n.target.join(' ')) }));
  });
}

test('console accessibility and cutover', async (t) => {
  const srv = await startServer();
  t.after(() => srv.stop());
  const token = await login(srv.base);
  const admin = api(srv.base, token);
  await admin.post('/api/policies', { name: 'Codenames', detectors: ['ProjectCodename'], action: 'replace', placeholder: 'CODENAME',
    llmPrompt: 'Internal project codenames such as Project Orion', llmExamples: [{ text: 'Ship Project Orion.', value: 'Project Orion' }] });
  await ingest(srv.base).post('/api/history', { type: 'override', action: 'override', status: 'Sent with user override', tool: 'chatgpt', event: 'submit',
    items: [{ category: 'SourceCode', count: 1, overridden: true, reasons: ['public snippet'] }] });

  const browser = await chromium.launch();
  t.after(() => browser.close());
  // axe is injected as an inline script, which the console's CSP rightly blocks.
  const context = await browser.newContext({ viewport: { width: 1440, height: 1000 }, bypassCSP: true });
  const page = await context.newPage();
  const fontRequests = [];
  const external = [];
  page.on('request', (r) => {
    const u = new URL(r.url());
    if (u.origin !== srv.base) external.push(r.url());
    if (u.pathname.endsWith('.woff2')) fontRequests.push(u.pathname);
  });
  page.on('dialog', (d) => d.accept());

  await t.test('old addresses redirect to /admin/', async () => {
    for (const p of ['/dashboard', '/console/']) {
      const r = await fetch(srv.base + p, { redirect: 'manual' });
      assert.equal(r.status, 301, p);
      assert.equal(r.headers.get('location'), '/admin/');
    }
    const r = await fetch(srv.base + '/admin', { redirect: 'manual' });
    assert.ok([301, 302].includes(r.status) && /\/admin\/$/.test(r.headers.get('location')), 'extension link /admin lands on /admin/');
  });

  await t.test('#/login has no WCAG A/AA violations, labelled fields and focus in the form', async () => {
    await page.goto(`${srv.base}/admin/`);
    await page.waitForSelector('[data-login]');
    assert.equal(await page.evaluate(() => document.activeElement.id), 'login-user', 'focus starts in Username');
    assert.equal(await page.getAttribute('#login-user', 'autocomplete'), 'username');
    assert.equal(await page.getAttribute('#login-pass', 'autocomplete'), 'current-password');
    assert.equal(await page.getAttribute('[data-error]', 'aria-live'), 'assertive');
    assert.deepEqual(await axe(page), []);
    await page.click('[data-submit]');
    assert.match(await page.textContent('[data-error]'), /Enter your username and password/);
    assert.equal(await page.evaluate(() => document.activeElement.id), 'login-user');
    assert.deepEqual(await axe(page), [], 'error state too');
  });

  await t.test('signs in', async () => {
    await signIn(page, srv.base);
  });

  await t.test('keyboard: skip link, heading focus on navigation', async () => {
    await page.goto(`${srv.base}/admin/`);
    await page.waitForSelector('#view h1');
    await page.keyboard.press('Tab');
    assert.equal(await page.evaluate(() => document.activeElement.textContent.trim()), 'Skip to content');
    await page.keyboard.press('Enter');
    assert.equal(await page.evaluate(() => document.activeElement.tagName), 'H1');
    await page.click('.nav:has-text("Audit log")');
    await page.waitForSelector('#view h1:has-text("Audit log")');
    await page.waitForFunction(() => document.activeElement && document.activeElement.textContent === 'Audit log');
  });

  for (const [route, ready] of [
    ['#/overview', '[data-recent] table'],
    ['#/policies/pol-custom-projectcodename', '[data-detail] .box'],
    ['#/policies/new', '[data-form]'],
    ['#/import', '[data-raw]'],
    ['#/audit', '[data-table] table']
  ]) {
    await t.test(`${route} has no WCAG A/AA violations`, async () => {
      await page.goto(`${srv.base}/admin/${route}`);
      await page.waitForSelector(ready);
      await page.waitForTimeout(150);
      assert.deepEqual(await axe(page), []);
    });
  }

  await t.test('the confirm dialog is accessible too', async () => {
    await page.goto(`${srv.base}/admin/#/audit`);
    await page.waitForSelector('[data-table] table');
    await page.click('[data-clearlog]');
    await page.waitForSelector('dialog[open]');
    assert.equal(await page.evaluate(() => document.activeElement.name), 'typed', 'focus starts in the dialog');
    assert.deepEqual(await axe(page), []);
    await page.keyboard.press('Escape');
    await page.waitForSelector('dialog', { state: 'detached' });
  });

  await t.test('fonts load from this server and nothing else is fetched', async () => {
    assert.ok(fontRequests.some((p) => p === '/admin/fonts/inter-latin-400-normal.woff2'), fontRequests.join());
    assert.ok(await page.evaluate(() => document.fonts.check('600 16px Inter')));
    assert.deepEqual(external, []);
  });

  await t.test('every screen fits a phone without horizontal scrolling', async () => {
    await page.setViewportSize({ width: 390, height: 844 });
    for (const route of ['#/overview', '#/policies', '#/policies/new', '#/import', '#/audit', '#/login']) {
      await page.goto(`${srv.base}/admin/${route}`);
      await page.waitForSelector('#view h1');
      await page.waitForTimeout(150);
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 390, route);
    }
  });
});
