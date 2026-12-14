'use strict';
// Browser E2E: Overview, rule editor (new/edit/guard), import, audit log.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const { startServer, login, api, ingest } = require('../helpers');
const { launch, openConsole, toast } = require('./console-helpers');

async function seed(base, n, at = Date.now()) {
  const a = ingest(base);
  const kinds = [
    { type: 'block', action: 'block', status: 'Blocked', tool: 'chatgpt', event: 'submit', policyId: 'pol-secrets-creds', items: [{ category: 'CredentialsAndSecrets', count: 2 }] },
    { type: 'redaction', action: 'redact', status: 'Redacted and sent', tool: 'gemini', event: 'paste', items: [{ category: 'EMAIL', count: 1 }] },
    { type: 'override', action: 'override', status: 'Sent with user override', tool: 'claude', event: 'submit', policyId: 'pol-source-code',
      items: [{ category: 'SourceCode', count: 1, overridden: true, reasons: ['=open-source SDK snippet'] }] }
  ];
  for (let i = 0; i < n; i++) await a.post('/api/history', { ...kinds[i % 3], at: at - i * 60e3 });
}

test('console: overview, editor, import and audit', async (t) => {
  const srv = await startServer();
  t.after(() => srv.stop());
  const token = await login(srv.base);
  const admin = api(srv.base, token);
  await seed(srv.base, 60);
  await seed(srv.base, 2, Date.now() - 3 * 86400e3); // outside 24h
  const policies = async () => (await api(srv.base).get('/api/policies')).json.policies;

  const { page, problems } = await launch(t);
  let dialogs = 'dismiss';
  page.on('dialog', (d) => (dialogs === 'accept' ? d.accept() : d.dismiss()));
  await openConsole(page, srv.base);

  await t.test('overview is the default screen and matches the server', async () => {
    assert.match(page.url(), /#\/overview$/);
    await page.waitForSelector('[data-recent] table');
    const s = (await admin.get('/api/stats?window=24h')).json;
    const kpis = await page.textContent('[data-kpis]');
    assert.match(kpis, /Active policies\s*18\s*\/ 19/);
    assert.match(kpis, new RegExp(`Findings, last 24 h\\s*${s.findings.total}`));
    assert.match(kpis, new RegExp(`User overrides, last 24 h\\s*${s.overrides.total}`));
    assert.match(await page.textContent('[data-attention]'), /1 policy paused/);
    assert.match(await page.textContent('[data-attention]'), /20 overrides on Proprietary source code/);
    assert.equal(await page.locator('[data-recent] tbody tr').count(), 6);
    assert.match(await page.textContent('[data-top]'), /CredentialsAndSecrets/);
    await page.click('[data-window="7d"]');
    await page.waitForFunction(() => /Findings, last 7 days/.test(document.querySelector('[data-kpis]').textContent));
    const s7 = (await admin.get('/api/stats?window=7d')).json;
    await page.waitForFunction((n) => document.querySelector('[data-kpis]').textContent.includes(`${n}`), String(s7.findings.total));
    assert.match(page.url(), /window=7d/);
  });

  await t.test('editor: validation, preview and create', async () => {
    await page.click('.nav:has-text("New policy")');
    await page.waitForSelector('[data-form]');
    await page.click('[data-save]');
    assert.match(await page.textContent('[data-err="name"]'), /Give the policy a name/);
    assert.match(await page.textContent('[data-err="detector"]'), /entity type/);
    assert.equal(await page.evaluate(() => document.activeElement.dataset.f), 'name');
    assert.equal(await page.getAttribute('[data-f="name"]', 'aria-invalid'), 'true');

    await page.fill('[data-f="name"]', 'Internal project codenames');
    await page.fill('[data-f="prompt"]', 'Confidential internal project codenames (e.g. Project Orion, Operation Phoenix).');
    await page.fill('[data-f="detector"]', 'IFSC');
    assert.match(await page.textContent('[data-err="detector"]'), /Already used by "Bank branch codes"/);
    await page.fill('[data-f="detector"]', 'ProjectCodename');
    await page.fill('[data-f="placeholder"]', 'CODENAME');
    await page.fill('[data-f="exText"]', 'We launch Project Helios in Q3.');
    await page.fill('[data-f="exVal"]', 'Project Atlas');
    assert.match(await page.textContent('[data-err="example"]'), /must appear exactly/);
    await page.fill('[data-f="exVal"]', 'Project Helios');
    assert.equal(await page.textContent('[data-err="example"]'), '');
    assert.match(await page.textContent('[data-preview]'), /We launch \[CODENAME_a91f0e\] in Q3\./);
    await page.click('[data-act="block"]');
    assert.match(await page.textContent('[data-preview]'), /Nothing is sent/);
    await page.click('[data-act="redact"]');
    assert.match(await page.textContent('[data-preview]'), /Sent to the AI tool\s*We launch\s+in Q3\./);
    await page.click('[data-act="replace"]');
    await page.selectOption('[data-f="override"]', 'never');
    await page.click('[data-status]');
    await page.click('[data-save]');
    await page.waitForURL(/#\/policies\/pol-custom-projectcodename$/);
    await toast(page, /Published "Internal project codenames"/);
    const p = (await policies()).find((x) => x.id === 'pol-custom-projectcodename');
    assert.equal(p.action, 'replace');
    assert.equal(p.override, 'never');
    assert.equal(p.status, 'inactive');
    assert.equal(p.placeholder, 'CODENAME');
    assert.deepEqual(p.llmExamples, [{ text: 'We launch Project Helios in Q3.', value: 'Project Helios' }]);
    assert.match(await page.textContent('[data-detail]'), /Paused, not enforced/);
  });

  await t.test('editor: edit, unsaved-changes guard, built-ins refused', async () => {
    await page.click('[data-detail] a:has-text("Edit rule")');
    await page.waitForSelector('[data-form]');
    assert.equal(await page.inputValue('[data-f="detector"]'), 'ProjectCodename');
    await page.click('[data-act="block"]');
    await page.fill('[data-f="description"]', 'Blocks codenames.');
    dialogs = 'dismiss';
    await page.click('.nav:has-text("Audit log")');
    await page.waitForTimeout(200);
    assert.match(page.url(), /\/edit$/, 'dismissed guard keeps the editor open');
    await page.click('[data-save]');
    await page.waitForURL(/#\/policies\/pol-custom-projectcodename$/);
    const p = (await policies()).find((x) => x.id === 'pol-custom-projectcodename');
    assert.equal(p.action, 'block');
    assert.equal(p.description, 'Blocks codenames.');

    await page.goto(`${srv.base}/admin/#/policies/pol-payment-card/edit`);
    await page.waitForSelector('.state:has-text("Built-in policies are not edited here")');
  });

  await t.test('import: invalid JSON, line errors, sample pack', async () => {
    await page.goto(`${srv.base}/admin/#/import`);
    await page.waitForSelector('[data-raw]');
    await page.fill('[data-raw]', '{"policies": [');
    await page.waitForSelector('.banner.err:has-text("does not parse")');
    assert.equal(await page.isDisabled('[data-import]'), true);
    await page.fill('[data-raw]', 'TierPricing | block | Confidential discount tables\nthis is not a rule');
    await page.waitForSelector('.result .rhead.ok:has-text("1 rule ready")');
    assert.match(await page.textContent('.result'), /Line 2: Expected/);
    await page.click('[data-sample]');
    await page.waitForSelector('.result .rhead.ok:has-text("2 rules ready to import · 1 will update existing")');
    const before = (await policies()).length;
    await page.click('[data-import]');
    await page.waitForURL(/#\/policies\?kind=custom$/);
    await toast(page, /Imported 2 rules/);
    const after = await policies();
    assert.equal(after.length, before + 1, 'codenames updated, deal terms added');
    assert.equal(await page.locator('table.data tbody tr').count(), 2);
  });

  await t.test('audit: filters, paging, CSV and clear', async () => {
    await page.click('.nav:has-text("Audit log")');
    await page.waitForSelector('[data-table] table');
    assert.match(await page.textContent('[data-shown]'), /Showing 50 of 60 events/);
    await page.click('[data-more]');
    await page.waitForFunction(() => /Showing 60 of 60/.test(document.querySelector('[data-shown]').textContent));
    assert.equal(await page.locator('[data-more]').count(), 0);

    await page.click('[data-outcome="override"]');
    await page.waitForFunction(() => /Showing 20 of 20/.test(document.querySelector('[data-shown]')?.textContent || ''));
    assert.match(page.url(), /outcome=override/);
    assert.match(await page.textContent('[data-table] tbody tr'), /“=open-source SDK snippet”/);
    assert.match(await page.textContent('[data-outcome="block"]'), /Blocked\s*20/);

    await page.click('[data-outcome=""]');
    await page.selectOption('[data-tool]', 'gemini');
    await page.waitForFunction(() => /Showing 20 of 20/.test(document.querySelector('[data-shown]')?.textContent || ''));
    await page.selectOption('[data-range]', 'all');
    await page.waitForFunction(() => /Showing 21 of 21 events/.test(document.querySelector('[data-shown]')?.textContent || ''));
    await page.selectOption('[data-tool]', '');
    await page.waitForFunction(() => /of 62 events/.test(document.querySelector('[data-shown]')?.textContent || ''));

    const [dl] = await Promise.all([page.waitForEvent('download'), page.click('[data-csv]')]);
    const csv = fs.readFileSync(await dl.path(), 'utf8');
    assert.match(dl.suggestedFilename(), /^aidlp-audit-\d{4}-\d{2}-\d{2}\.csv$/);
    assert.equal(csv.trim().split('\r\n').length, 63);
    assert.match(csv, /"'=open-source SDK snippet"/);

    await page.click('[data-clearlog]');
    assert.equal(await page.isDisabled('dialog [data-ok]'), true);
    await page.fill('dialog input[name="typed"]', 'CLEAR');
    await page.click('dialog [data-ok]');
    await toast(page, /62 events removed/);
    await page.waitForSelector('.state:has-text("No events")');
    assert.equal((await admin.get('/api/history?includeClean=1')).json.total, 0);
  });

  await t.test('no console errors or CSP violations', async () => {
    assert.deepEqual(problems.filter((m) => !/status of (401|403)/.test(m)), []);
  });
});
