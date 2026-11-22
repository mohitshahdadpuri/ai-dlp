'use strict';
// Unit tests for the pure logic inside the console views.
const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('path');

const load = (p) => import(require('node:url').pathToFileURL(path.resolve(__dirname, '..', 'public', 'admin', 'js', 'views', p)).href);

const POLICIES = [
  { id: 'pol-bank-routing', name: 'Bank branch codes', detectors: ['IFSC'], status: 'active', modified: false },
  { id: 'pol-custom-projectcodename', name: 'Codenames', detectors: ['ProjectCodename'], status: 'active', custom: true }
];
const blank = { name: 'Deal terms', category: '', description: '', prompt: 'Non-public acquisition bid prices and term sheets.',
  detector: 'ConfidentialDeal', placeholder: 'DEAL', exText: 'Our offer is $145M.', exVal: '$145M', action: 'replace', override: 'justify', status: 'active' };

test('validateRule: required fields, detector shape and uniqueness, example', async () => {
  const { validateRule } = await load('editor.js');
  assert.deepEqual(validateRule(blank, POLICIES, null).errors, {});
  const e1 = validateRule({ ...blank, name: ' ', detector: '', prompt: '' }, POLICIES, null).errors;
  assert.deepEqual(Object.keys(e1).sort(), ['detector', 'name', 'prompt']);
  assert.match(validateRule({ ...blank, detector: '9bad name' }, POLICIES, null).errors.detector, /Letters, digits/);
  assert.match(validateRule({ ...blank, detector: 'ifsc' }, POLICIES, null).errors.detector, /Already used by "Bank branch codes"/);
  assert.equal(validateRule({ ...blank, detector: 'ProjectCodename' }, POLICIES, 'pol-custom-projectcodename').errors.detector, undefined,
    'a rule may keep its own detector when edited');
  assert.match(validateRule({ ...blank, exVal: '$999M' }, POLICIES, null).errors.example, /must appear exactly/);
  assert.match(validateRule({ ...blank, exVal: '' }, POLICIES, null).errors.example, /both/);
  assert.equal(validateRule({ ...blank, exText: '', exVal: '' }, POLICIES, null).errors.example, undefined);
  assert.match(validateRule({ ...blank, placeholder: 'A-B' }, POLICIES, null).errors.placeholder, /Letters/);
  const checks = validateRule({ ...blank, prompt: 'short' }, POLICIES, null).checks;
  assert.deepEqual(checks.map((c) => c.ok), [true, true, false]);
});

test('previewOutcome per action', async () => {
  const { previewOutcome } = await load('editor.js');
  const r = previewOutcome(blank);
  assert.deepEqual(r.parts, { before: 'Our offer is ', value: '$145M', after: '.' });
  assert.deepEqual(r.outcome, { kind: 'parts', before: 'Our offer is ', mid: '[DEAL_a91f0e]', after: '.' });
  assert.equal(previewOutcome({ ...blank, placeholder: '' }).outcome.mid, '[CONFIDENTIALDEAL_a91f0e]');
  assert.deepEqual(previewOutcome({ ...blank, action: 'redact' }).outcome, { kind: 'parts', before: 'Our offer is ', mid: '', after: '.' });
  assert.match(previewOutcome({ ...blank, action: 'block' }).outcome.text, /Nothing is sent/);
  assert.equal(previewOutcome({ ...blank, action: 'warn' }).outcome.text, 'Our offer is $145M.');
});

test('toPayload and describeError for imports', async () => {
  const { toPayload, describeError, SAMPLE_PACK } = await load('import.js');
  assert.deepEqual(toPayload('  '), { empty: true });
  assert.deepEqual(toPayload('[{"name":"a"}]'), { payload: { policies: [{ name: 'a' }] } });
  assert.deepEqual(toPayload('{"policies":[]}'), { payload: { policies: [] } });
  assert.match(toPayload('{"oops"').error, /does not parse/);
  assert.deepEqual(toPayload('A | block | x'), { payload: { text: 'A | block | x' } });
  assert.equal(describeError({ line: 3, message: 'bad' }), 'Line 3: bad');
  assert.equal(describeError({ index: 0, message: 'bad' }), 'Rule 1: bad');
  assert.equal(describeError({ message: 'bad' }), 'bad');
  assert.equal(SAMPLE_PACK.policies.length, 2);
});

test('attentionItems', async () => {
  const { attentionItems } = await load('overview.js');
  assert.deepEqual(attentionItems(POLICIES, null), []);
  const ps = [{ ...POLICIES[0], status: 'inactive', modified: true }, POLICIES[1]];
  const stats = { window: '7d', overrides: { topPolicies: [{ policyId: 'pol-custom-projectcodename', count: 12 }] } };
  const items = attentionItems(ps, stats);
  assert.deepEqual(items.map((i) => i.title), [
    '1 policy paused', '12 overrides on Codenames', '1 built-in policy differs from default'
  ]);
  assert.equal(items[1].href, '#/audit?outcome=override&range=7d');
  assert.equal(attentionItems(ps, { window: '24h', overrides: { topPolicies: [{ policyId: 'x', count: 9 }] } }).length, 2, 'under 10 overrides is not flagged');
});

test('auditParams', async () => {
  const { auditParams } = await load('audit.js');
  assert.deepEqual(auditParams({ outcome: '', tool: '', range: 'all' }), { limit: 50 });
  assert.deepEqual(auditParams({ outcome: 'override', tool: 'chatgpt', range: '7d' }), { limit: 50, outcome: 'override', tool: 'chatgpt', range: '7d' });
});
