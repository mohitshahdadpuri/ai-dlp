'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const { startServer, login, api } = require('./helpers');

const find = (list, id) => list.find((p) => p.id === id);

test('policy API: kinds, change info, reset, validate', async (t) => {
  const srv = await startServer();
  t.after(() => srv.stop());
  const anon = api(srv.base);
  const token = await login(srv.base);
  const admin = api(srv.base, token);

  await t.test('GET /api/policies decorates every policy', async () => {
    const r = (await anon.get('/api/policies')).json;
    assert.equal(r.versionUpdatedAt, null);
    assert.equal(find(r.policies, 'pol-payment-card').kind, 'pattern');
    assert.equal(find(r.policies, 'pol-pii-personal').kind, 'ai');
    assert.equal(find(r.policies, 'pol-malware').kind, 'pattern');
    const card = find(r.policies, 'pol-payment-card');
    assert.deepEqual(card.defaults, { status: 'active', action: 'block', override: 'never' });
    assert.equal(card.modified, false);
    assert.equal(card.updatedAt, undefined);
    assert.equal(r.policies.filter((p) => p.kind === 'ai').length, 9);
  });

  let v0;
  await t.test('a session PATCH marks the policy modified and records who/when', async () => {
    v0 = (await anon.get('/api/policies')).json.version;
    const r = (await admin.patch('/api/policies/pol-bank-routing', { action: 'block' })).json;
    assert.equal(r.changed, true);
    assert.equal(r.version, v0 + 1);
    assert.equal(r.policy.modified, true);
    assert.equal(r.policy.updatedBy, 'admin');
    assert.equal(r.policy.updatedInVersion, v0 + 1);
    assert.ok(Date.parse(r.policy.updatedAt));
    const list = (await anon.get('/api/policies')).json;
    assert.equal(list.versionUpdatedAt, r.policy.updatedAt);
  });

  await t.test('a PATCH without sign-in (POC demo) is attributed to the admin user', async () => {
    const r = (await anon.patch('/api/policies/pol-device', { status: 'inactive' })).json;
    assert.equal(r.success, true);
    assert.equal(r.policy.updatedBy, 'admin');
  });

  await t.test('reset restores defaults, bumps once, refuses custom/unknown', async () => {
    const before = (await anon.get('/api/policies')).json.version;
    const r = (await admin.post('/api/policies/pol-bank-routing/reset')).json;
    assert.equal(r.changed, true);
    assert.equal(r.version, before + 1);
    assert.equal(r.policy.action, 'warn');
    assert.equal(r.policy.modified, false);
    assert.equal(r.policy.updatedInVersion, before + 1);
    const again = (await admin.post('/api/policies/pol-bank-routing/reset')).json;
    assert.equal(again.changed, false);
    assert.equal(again.version, before + 1);
    assert.equal((await admin.post('/api/policies/nope/reset')).status, 404);

    const created = (await admin.post('/api/policies', { name: 'Codenames', detectors: ['ProjectCodename'], action: 'replace',
      llmPrompt: 'Project codenames' })).json;
    assert.equal(created.policy.kind, 'custom');
    assert.equal(created.policy.updatedBy, 'admin');
    assert.equal((await admin.post(`/api/policies/${created.policy.id}/reset`)).status, 400);
  });

  await t.test('validate reports rules and errors and saves nothing', async () => {
    const before = (await anon.get('/api/policies')).json;
    const r = await admin.post('/api/policies/validate', {
      policies: [
        { name: 'Deal terms', detectors: ['ConfidentialDeal'], action: 'block', llmPrompt: 'bid prices' },
        { name: 'Codenames again', detectors: ['ProjectCodename'], action: 'warn' },
        { action: 'block' },
        { id: 'pol-payment-card', name: 'Hijack', detectors: ['X'] }
      ]
    });
    assert.equal(r.status, 200);
    assert.deepEqual(r.json.rules.map((x) => [x.id, x.willUpdate, x.kind]), [
      ['pol-custom-confidentialdeal', false, 'custom'],
      ['pol-custom-projectcodename', true, 'custom']
    ]);
    assert.deepEqual(r.json.errors.map((e) => e.index), [2, 3]);
    assert.match(r.json.errors[1].message, /built-in/);
    const after = (await anon.get('/api/policies')).json;
    assert.equal(after.version, before.version);
    assert.equal(after.policies.length, before.policies.length);

    const text = await admin.post('/api/policies/validate', {
      text: '# comment\nTierPricing | block | discount tables\nnot a rule\n | warn | x\nCodeName: internal names'
    });
    assert.deepEqual(text.json.rules.map((x) => x.detectors[0]), ['TierPricing', 'CodeName']);
    assert.deepEqual(text.json.errors.map((e) => e.line), [3, 4]);

    assert.equal((await admin.post('/api/policies/validate', {})).status, 400);
    assert.equal((await anon.post('/api/policies/validate', { text: 'CodeName: internal names' })).status, 200, 'no sign-in needed');
  });

  await t.test('upload imports the valid rules and returns the errors', async () => {
    const r = (await admin.post('/api/policies/upload', { text: 'TierPricing | block | discount tables\ngarbage' })).json;
    assert.equal(r.imported, 1);
    assert.deepEqual(r.errors, [{ line: 2, message: 'Expected "Detector | action | instruction" or "Detector: instruction"' }]);
    const pol = find(r.policies, 'pol-custom-tierpricing');
    assert.equal(pol.updatedBy, 'admin');
  });

  await t.test('delete drops the change info; metadata survives a restart', async () => {
    assert.equal((await admin.del('/api/policies/pol-custom-tierpricing')).json.success, true);
    await srv.stop();
    const meta = JSON.parse(fs.readFileSync(path.join(srv.logDir, 'policy-meta.json'), 'utf8'));
    assert.equal(meta.meta['pol-custom-tierpricing'], undefined);
    assert.ok(meta.meta['pol-bank-routing']);

    const again = await startServer({}, { logDir: srv.logDir });
    t.after(() => again.stop());
    const list = (await api(again.base).get('/api/policies')).json;
    assert.equal(list.versionUpdatedAt, meta.versionUpdatedAt);
    assert.equal(find(list.policies, 'pol-device').updatedBy, 'admin');
    assert.equal(find(list.policies, 'pol-device').modified, true);
    assert.equal(find(list.policies, 'pol-custom-projectcodename').updatedBy, 'admin');
  });
});

test('verify reports when the built-in demo password is in use', async (t) => {
  const configured = await startServer();
  t.after(() => configured.stop());
  assert.equal((await api(configured.base).get('/api/admin/verify')).json.usingDefaultCredentials, false);

  const demo = await startServer({ AIDLP_ADMIN_PASS: '' });
  t.after(() => demo.stop());
  assert.equal((await api(demo.base).get('/api/admin/verify')).json.usingDefaultCredentials, true);
  await login(demo.base, 'admin123');
});

test('admin login session authenticates across independent server instances', async (t) => {
  const secret = 'shared-cloud-admin-token';
  const first = await startServer({ AIDLP_ADMIN_TOKEN: secret });
  const second = await startServer({ AIDLP_ADMIN_TOKEN: secret });
  t.after(() => first.stop());
  t.after(() => second.stop());

  const loggedIn = await api(first.base).post('/api/admin/login', {
    username: 'admin',
    password: secret
  });
  assert.equal(loggedIn.status, 200);
  assert.notEqual(loggedIn.json.token, secret);

  const secondInstance = api(second.base, loggedIn.json.token);
  assert.equal((await secondInstance.get('/api/admin/verify')).json.authenticated, true);
  assert.equal((await secondInstance.get('/api/history')).status, 200);
});
