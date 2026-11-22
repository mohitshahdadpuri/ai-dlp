'use strict';
const { chromium } = require('playwright');

// Launch a page that records console errors, page errors and CSP violations.
async function launch(t, viewport = { width: 1440, height: 1000 }) {
  const browser = await chromium.launch();
  t.after(() => browser.close());
  const context = await browser.newContext({ viewport, acceptDownloads: true });
  const page = await context.newPage();
  const problems = [];
  page.on('console', (m) => { if (m.type() === 'error') problems.push(`console: ${m.text()}`); });
  page.on('pageerror', (e) => problems.push(`pageerror: ${e.message}`));
  await page.addInitScript(() => {
    document.addEventListener('securitypolicyviolation', (e) => console.error(`CSP ${e.violatedDirective} ${e.blockedURI}`));
  });
  return { browser, context, page, problems };
}

// The console has no sign-in (POC demo): it opens straight onto a page.
async function openConsole(page, base, hash = '') {
  await page.goto(`${base}/admin/${hash}`);
  await page.waitForSelector('#view .page');
}

// Wait for a toast containing text; returns its text.
async function toast(page, re) {
  const loc = page.locator('#toasts .toast', { hasText: re }).first();
  await loc.waitFor();
  return loc.textContent();
}

module.exports = { launch, openConsole, toast };
