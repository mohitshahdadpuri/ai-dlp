'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const { startServer, login, api, ingest, INGEST_TOKEN } = require('./helpers');

test('audit history API', async (t) => {
  const srv = await startServer();
  t.after(() => srv.stop());
  const anon = api(srv.base);
  const token = await login(srv.base);
  const admin = api(srv.base, token);
  const endpoint = ingest(srv.base);
  const now = Date.now();

  await t.test('POST needs the ingest token or an admin; nothing else is stored', async () => {
    const e = { type: 'scan', status: 'Clean', tool: 'forged', event: 'submit', items: [] };
    const r = await anon.post('/api/history', e);
    assert.equal(r.status, 401);
    assert.equal(r.json.ingestTokenRequired, true);
    assert.equal((await ingest(srv.base, 'wrong-ingest-token-0123456789').post('/api/history', e)).status, 401);
    assert.equal((await ingest(srv.base, INGEST_TOKEN + 'x').post('/api/history', e)).status, 401);
    assert.equal((await ingest(srv.base, '').post('/api/history', e)).status, 401);
    assert.equal((await api(srv.base, 'stale-token').post('/api/history', e)).status, 401);
    // A session cookie is not accepted on this any-origin route.
    const { loginCookie } = require('./helpers');
    const { cookie } = await loginCookie(srv.base);
    assert.equal((await api(srv.base, null, { cookie }).post('/api/history', e)).status, 401);
    // The ingest token is not an admin credential.
    for (const p of ['/api/history', '/api/stats', '/api/history/export.csv']) {
      assert.equal((await api(srv.base, INGEST_TOKEN).get(p)).status, 401, p);
      assert.equal((await endpoint.get(p)).status, 401, p);
    }
    assert.equal((await endpoint.del('/api/history')).status, 401);
    assert.equal((await admin.get('/api/history?includeClean=1')).json.total, 0, 'refused posts left no trace');
  });

  await t.test('endpoints POST with the ingest token; values are never stored', async () => {
    const posts = [
      { type: 'block', status: 'Blocked', action: 'block', sent: false, tool: 'chatgpt', event: 'submit', at: now - 1000,
        policyId: 'pol-secrets-creds', items: [{ category: 'CredentialsAndSecrets', count: 2, value: 'AKIA-SECRET' }] },
      { type: 'redaction', status: 'Redacted and sent', action: 'redact', sent: true, tool: 'gemini', event: 'paste', at: now - 2000,
        items: [{ category: 'EMAIL', count: 1 }] },
      { type: 'detection', status: 'Flagged, sent', tool: 'chatgpt', event: 'paste', at: now - 3000, policyId: 'pol-infra',
        items: [{ category: 'IPv4', count: 1, overridden: true, reasons: ['=cmd|calc'] }] },
      { type: 'scan', status: 'Clean', tool: 'claude', event: 'submit', at: now - 4000, items: [] }
    ];
    for (const p of posts) {
      const r = await endpoint.post('/api/history', p);
      assert.equal(r.status, 200);
    }
    const bad = await endpoint.post('/api/history', { tool: 'x' });
    assert.equal(bad.status, 400);
  });

  await t.test('reading, exporting, stats and clearing need an admin', async () => {
    for (const p of ['/api/history', '/api/history/export.csv', '/api/stats']) {
      const r = await anon.get(p);
      assert.equal(r.status, 401, p);
      assert.equal(r.json.adminTokenRequired, true, p);
      assert.ok(!r.text.includes('AKIA'), p);
      assert.equal((await api(srv.base, 'stale-token').get(p)).status, 401, p);
      assert.equal((await admin.get(p)).status, 200, p);
    }
    assert.equal((await anon.del('/api/history')).status, 401);
    assert.equal((await api(srv.base, 'secret-pass-42').get('/api/history')).status, 401, 'raw password is not a token');
  });

  await t.test('GET /api/history returns action/sent, filters and facets', async () => {
    const all = await admin.get('/api/history');
    assert.equal(all.status, 200);
    assert.equal(all.json.total, 3, 'clean scan hidden by default');
    assert.deepEqual(all.json.entries.map((e) => e.action), ['block', 'redact', 'warn']);
    assert.equal(all.json.entries[0].sent, false);
    assert.ok(!all.text.includes('AKIA-SECRET'));
    assert.equal((await admin.get('/api/history?includeClean=1')).json.total, 4);

    const blocked = await admin.get('/api/history?outcome=block');
    assert.deepEqual(blocked.json.entries.map((e) => e.tool), ['chatgpt']);
    assert.equal(blocked.json.facets.outcomes.all, 3);
    assert.equal(blocked.json.facets.outcomes.override, 1);

    const gpt = await admin.get('/api/history?tool=chatgpt');
    assert.equal(gpt.json.total, 2);
    assert.deepEqual(gpt.json.facets.tools.map((x) => x.tool).sort(), ['chatgpt', 'gemini']);

    const page1 = await admin.get('/api/history?limit=2');
    assert.equal(page1.json.entries.length, 2);
    assert.ok(page1.json.nextCursor);
    const page2 = await admin.get(`/api/history?limit=2&cursor=${page1.json.nextCursor}`);
    assert.deepEqual(page2.json.entries.map((e) => e.action), ['warn']);
    assert.equal(page2.json.nextCursor, null);
  });

  await t.test('GET /api/stats summarises the window', async () => {
    const s = (await admin.get('/api/stats?window=24h')).json;
    assert.equal(s.success, true);
    assert.equal(s.events.total, 3);
    assert.equal(s.events.byAction.block, 1);
    assert.equal(s.findings.total, 4);
    assert.equal(s.overrides.total, 1);
    assert.equal(s.overrides.withReason, 1);
    assert.equal(s.overrides.topPolicies[0].policyId, 'pol-infra');
  });

  await t.test('CSV export is an escaped attachment', async () => {
    const r = await admin.get('/api/history/export.csv?outcome=override');
    assert.equal(r.status, 200);
    assert.match(r.headers.get('content-type'), /text\/csv/);
    assert.match(r.headers.get('content-disposition'), /attachment; filename="aidlp-audit-\d{4}-\d{2}-\d{2}\.csv"/);
    const lines = r.text.trim().split('\r\n');
    assert.equal(lines.length, 2);
    assert.match(lines[1], /"'=cmd\|calc"/, 'formula neutralised');
  });

  await t.test('history survives a restart (flushed on shutdown) and DELETE clears it', async () => {
    await srv.stop();
    const file = path.join(srv.logDir, 'history.json');
    assert.equal(JSON.parse(fs.readFileSync(file, 'utf8')).length, 4);

    const again = await startServer({}, { logDir: srv.logDir });
    t.after(() => again.stop());
    const tok = await login(again.base);
    const a2 = api(again.base, tok);
    assert.equal((await a2.get('/api/history')).json.total, 3);
    const del = await a2.del('/api/history');
    assert.equal(del.json.cleared, 4);
    assert.equal((await a2.get('/api/history?includeClean=1')).json.total, 0);
    assert.deepEqual(JSON.parse(fs.readFileSync(file, 'utf8')), []);
  });
});

test('legacy history.json entries are readable and get an action', async (t) => {
  const os = require('os');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aidlp-legacy-'));
  fs.writeFileSync(path.join(dir, 'history.json'), JSON.stringify([
    { id: 'h-1', at: Date.now() - 1000, tool: 'chatgpt', event: 'submit', type: 'replacement', status: 'Replaced and sent', items: [{ category: 'PersonName', count: 3 }] },
    { id: 'h-2', at: Date.now() - 2000, tool: 'chatgpt', event: 'submit', type: 'detection', status: 'Flagged, sent', items: [{ category: 'IPv4', count: 1 }] }
  ]));
  const srv = await startServer({}, { logDir: dir });
  t.after(() => srv.stop());
  const admin = api(srv.base, await login(srv.base));
  const r = await admin.get('/api/history');
  assert.deepEqual(r.json.entries.map((e) => e.action), ['replace', 'warn']);
});

test('ingest: an admin may POST; several keys rotate; no key means 503', async (t) => {
  const srv = await startServer({ AIDLP_INGEST_TOKEN: 'old-ingest-key-0123456789ab, new-ingest-key-0123456789ab' });
  t.after(() => srv.stop());
  const e = { type: 'scan', status: 'Clean', tool: 'chatgpt', event: 'submit', items: [] };
  assert.equal((await ingest(srv.base, 'old-ingest-key-0123456789ab').post('/api/history', e)).status, 200);
  assert.equal((await ingest(srv.base, 'new-ingest-key-0123456789ab').post('/api/history', e)).status, 200);
  assert.equal((await ingest(srv.base, INGEST_TOKEN).post('/api/history', e)).status, 401);
  const admin = api(srv.base, await login(srv.base));
  assert.equal((await admin.post('/api/history', e)).status, 200);
  assert.equal((await admin.get('/api/history?includeClean=1')).json.total, 3);

  const off = await startServer({ AIDLP_INGEST_TOKEN: '' });
  t.after(() => off.stop());
  const r = await ingest(off.base).post('/api/history', e);
  assert.equal(r.status, 503);
  assert.equal(r.json.ingestTokenRequired, true);
  assert.equal((await api(off.base).post('/api/history', e)).status, 503);
  // An admin can still record events (scripts, the signed-in popup).
  assert.equal((await api(off.base, await login(off.base)).post('/api/history', e)).status, 200);
  assert.match(off.output(), /Audit ingest DISABLED/);
});
