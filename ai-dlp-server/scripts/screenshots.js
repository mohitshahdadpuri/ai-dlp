'use strict';
// Regenerates docs/screenshots/*.png from a throwaway server seeded with
// sample data.  Usage: npm run screenshots
const path = require('path');
const { chromium } = require('playwright');
const { startServer, login, api, ingest } = require('../test/helpers');

const OUT = path.resolve(__dirname, '..', 'docs', 'screenshots');

const EVENTS = [
  ['block', 'Blocked', 'chatgpt', 'submit', 'CredentialsAndSecrets', 2, null, 'pol-secrets-creds', 'Credentials, passwords & secrets (AI)'],
  ['redact', 'Redacted and sent', 'gemini', 'paste', 'EMAIL', 1, null, 'pol-contact', 'Personal contact details'],
  ['replace', 'Replaced and sent', 'claude', 'submit', 'PersonName', 3, null, 'pol-pii-personal', 'Personal names, addresses & DOB (AI)'],
  ['override', 'Sent with user override', 'chatgpt', 'submit', 'SourceCode', 1, 'Snippet is from our open-source SDK', 'pol-source-code', 'Proprietary source code & SQL schemas (AI)'],
  ['block', 'Blocked', 'copilot', 'upload', 'Blocked file type', 1, null, 'pol-malware', 'Malicious file upload']
];
const TYPE = { redact: 'redaction', replace: 'replacement' };

(async () => {
  const srv = await startServer();
  try {
    const admin = api(srv.base, await login(srv.base));
    await admin.post('/api/policies/upload', { policies: [
      { name: 'Internal project codenames', action: 'replace', override: 'justify', detectors: ['ProjectCodename'], placeholder: 'CODENAME',
        description: 'Masks confidential internal project codenames before prompt submission.',
        llmPrompt: 'Confidential internal project codenames, operation names, or unreleased initiative titles (e.g. Project Orion, Operation Phoenix).',
        llmExamples: [{ text: 'Share the timeline for Project Orion with ops.', value: 'Project Orion' }] },
      { name: 'Unpublished M&A deal terms', action: 'block', override: 'never', detectors: ['ConfidentialDeal'], placeholder: 'DEAL',
        description: 'Blocks confidential acquisition prices and term-sheet figures.',
        llmPrompt: 'Non-public acquisition bid prices, valuation multiples, or confidential merger term-sheet details.' }
    ] });
    const now = Date.now();
    for (let i = 0; i < 14; i++) {
      const [action, status, tool, event, category, count, reason, policyId, policyName] = EVENTS[i % EVENTS.length];
      await ingest(srv.base).post('/api/history', { type: TYPE[action] || action, action, status, tool, event, policyId, policyName,
        at: now - i * 7 * 60e3, items: [{ category, count, ...(reason ? { overridden: true, reasons: [reason] } : {}) }] });
    }

    const browser = await chromium.launch();
    const page = await browser.newPage({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 2 });
    page.on('dialog', (d) => d.accept());
    const shot = async (name, opts = {}) => {
      await page.waitForTimeout(250);
      await page.mouse.move(0, 0);
      await page.screenshot({ path: path.join(OUT, `${name}.png`), fullPage: true, ...opts });
      console.log(`  ${name}.png`);
    };

    await page.goto(`${srv.base}/admin/`);
    await page.waitForSelector('[data-login]');
    await shot('login');
    await page.fill('#login-user', 'admin');
    await page.fill('#login-pass', 'secret-pass-42');
    await page.click('[data-submit]');
    await page.waitForSelector('[data-recent] table');
    await shot('overview');

    await page.goto(`${srv.base}/admin/#/policies/pol-custom-projectcodename`);
    await page.waitForSelector('[data-detail] .box');
    await shot('policies');

    await page.goto(`${srv.base}/admin/#/policies/new`);
    await page.waitForSelector('[data-form]');
    for (const [k, v] of [['name', 'Customer tier pricing'], ['description', 'Confidential discount tables and quotes.'],
      ['prompt', 'Confidential customer discount tiers, negotiated price lists and quote figures (e.g. Tier 2 at 18% off list).'],
      ['detector', 'TierPricing'], ['placeholder', 'PRICE'], ['exText', 'Acme gets Tier 2 at 18% off list this year.'], ['exVal', 'Tier 2 at 18% off list']]) {
      await page.fill(`[data-f="${k}"]`, v);
    }
    await page.locator('[data-f="exVal"]').blur();
    await shot('policy-editor');

    await page.goto(`${srv.base}/admin/#/import`);
    await page.waitForSelector('[data-raw]');
    await page.fill('[data-raw]', 'TierPricing | block | Confidential discount tables and customer pricing quotes | PRICE\nSupplierContract: Unsigned supplier contract terms and renewal prices\nnot a valid rule');
    await page.waitForSelector('.result');
    await page.locator('[data-raw]').blur();
    await shot('import');

    await page.goto(`${srv.base}/admin/#/audit`);
    await page.waitForSelector('[data-table] table');
    await shot('audit-log');

    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto(`${srv.base}/admin/#/overview`);
    await page.waitForSelector('[data-recent] table');
    await shot('overview-phone', { fullPage: false });

    await browser.close();
  } finally {
    await srv.stop();
  }
})().catch((err) => { console.error(err); process.exit(1); });
