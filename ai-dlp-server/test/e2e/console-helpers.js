'use strict';
const { chromium } = require('playwright');

// Launch a page that records console errors, page errors and CSP violations.
async function launch(t, viewport = { width: 1440, height: 1000 }, contextOptions = {}) {
  const browser = await chromium.launch();
  t.after(() => browser.close());
  const context = await browser.newContext({ viewport, acceptDownloads: true, ...contextOptions });
  const page = await context.newPage();
  const problems = [];
  page.on('console', (m) => { if (m.type() === 'error') problems.push(`console: ${m.text()}`); });
  page.on('pageerror', (e) => problems.push(`pageerror: ${e.message}`));
  await page.addInitScript(() => {
    document.addEventListener('securitypolicyviolation', (e) => console.error(`CSP ${e.violatedDirective} ${e.blockedURI}`));
  });
  return { browser, context, page, problems };
}

// Signs in through the console's sign-in screen; the session cookie then
// stays in the page's browser context.
async function signIn(page, base, { username = 'admin', password = 'secret-pass-42', hash = '#/login' } = {}) {
  await page.goto(`${base}/admin/${hash}`);
  await page.waitForSelector('[data-login]');
  await page.fill('#login-user', username);
  await page.fill('#login-pass', password);
  await page.click('[data-submit]');
  await page.waitForSelector('.sidebar [data-user]');
}

// Opens a console screen, signing in first if the console asks for it.
async function openConsole(page, base, hash = '') {
  await page.goto(`${base}/admin/${hash}`);
  await page.waitForSelector('#view .page, [data-login]');
  if (await page.locator('[data-login]').count()) {
    await page.fill('#login-user', 'admin');
    await page.fill('#login-pass', 'secret-pass-42');
    await page.click('[data-submit]');
  }
  await page.waitForSelector('#view .page');
}

// Wait for a toast containing text; returns its text.
async function toast(page, re) {
  const loc = page.locator('#toasts .toast', { hasText: re }).first();
  await loc.waitFor();
  return loc.textContent();
}

module.exports = { launch, signIn, openConsole, toast };
