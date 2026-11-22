'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const H = require('../history-query');

const NOW = Date.UTC(2026, 10, 20, 12, 0, 0);
const MIN = 60e3, HOUR = 3600e3;

function entry(over = {}) {
  return H.sanitiseEntry({ type: 'block', status: 'Blocked', tool: 'chatgpt', event: 'submit',
    items: [{ category: 'PAN', count: 1 }], ...over }, { now: NOW, id: over.id });
}

test('deriveAction maps legacy type/status labels', () => {
  assert.equal(H.deriveAction({ type: 'block' }), 'block');
  assert.equal(H.deriveAction({ type: 'redaction' }), 'redact');
  assert.equal(H.deriveAction({ type: 'replacement' }), 'replace');
  assert.equal(H.deriveAction({ type: 'override' }), 'override');
  assert.equal(H.deriveAction({ type: 'detection', status: 'Flagged, sent' }), 'warn');
  assert.equal(H.deriveAction({ type: 'detection', status: 'Allowed by policy' }), 'allow');
  assert.equal(H.deriveAction({ type: 'scan', status: 'Clean' }), 'allow');
  assert.equal(H.deriveAction({ type: 'block', action: 'warn' }), 'warn', 'a valid stored action wins');
  assert.equal(H.deriveAction({ type: 'block', action: 'nonsense' }), 'block');
});

test('sanitiseEntry keeps action and sent, drops unknown fields and values', () => {
  const e = H.sanitiseEntry({
    type: 'detection', status: 'Flagged, sent', action: 'warn', sent: true, tool: 'claude',
    rawText: 'card 4111 1111 1111 1111',
    items: [{ category: 'PAN', count: 2, value: 'ABCDE1234F', overridden: true, reasons: ['ok'.repeat(200)] }]
  }, { now: NOW });
  assert.equal(e.action, 'warn');
  assert.equal(e.sent, true);
  assert.equal(e.rawText, undefined);
  assert.equal(e.items[0].value, undefined);
  assert.equal(e.items[0].reasons[0].length, 200);
  assert.ok(!JSON.stringify(e).includes('4111'));
});

test('sanitiseEntry derives action when the client omits it', () => {
  assert.equal(H.sanitiseEntry({ type: 'redaction' }, { now: NOW }).action, 'redact');
  assert.equal('sent' in H.sanitiseEntry({ type: 'block' }, { now: NOW }), false);
});

test('normaliseStored backfills action on legacy entries', () => {
  const e = H.normaliseStored({ id: 'h1', at: NOW, type: 'replacement', status: 'Replaced and sent' });
  assert.equal(e.action, 'replace');
  assert.deepEqual(e.items, []);
  assert.equal(H.normaliseStored(null), null);
});

function fixture() {
  return [
    entry({ id: 'a', at: NOW - 1 * MIN, action: 'block', tool: 'chatgpt', policyId: 'pol-secrets-creds' }),
    entry({ id: 'b', at: NOW - 2 * MIN, type: 'redaction', action: 'redact', tool: 'gemini' }),
    entry({ id: 'c', at: NOW - 3 * MIN, type: 'override', action: 'override', tool: 'claude', policyId: 'pol-source-code',
      items: [{ category: 'SourceCode', count: 1, overridden: true, reasons: ['public snippet'] }] }),
    entry({ id: 'd', at: NOW - 4 * MIN, type: 'detection', status: 'Flagged, sent', action: 'warn', tool: 'chatgpt', policyId: 'pol-infra',
      items: [{ category: 'IPv4', count: 1 }, { category: 'IPv6', count: 1, overridden: true, reasons: [] }] }),
    entry({ id: 'e', at: NOW - 2 * HOUR, action: 'block', tool: 'copilot' }),
    entry({ id: 'f', at: NOW - 3 * 86400e3, action: 'block', tool: 'chatgpt' }),
    entry({ id: 'g', at: NOW - 5 * MIN, type: 'scan', status: 'Clean', items: [] })
  ];
}

test('queryHistory hides clean scans unless asked', () => {
  const h = fixture();
  assert.equal(H.queryHistory(h, {}, NOW).total, 6);
  assert.equal(H.queryHistory(h, { includeClean: '1' }, NOW).total, 7);
});

test('queryHistory filters by outcome, tool, policy and time', () => {
  const h = fixture();
  assert.deepEqual(H.queryHistory(h, { outcome: 'block' }, NOW).entries.map((e) => e.id), ['a', 'e', 'f']);
  assert.deepEqual(H.queryHistory(h, { outcome: 'override' }, NOW).entries.map((e) => e.id), ['c', 'd'],
    'override matches overridden items on non-override entries too');
  assert.deepEqual(H.queryHistory(h, { tool: 'chatgpt' }, NOW).entries.map((e) => e.id), ['a', 'd', 'f']);
  assert.deepEqual(H.queryHistory(h, { policyId: 'pol-infra' }, NOW).entries.map((e) => e.id), ['d']);
  assert.deepEqual(H.queryHistory(h, { range: '1h' }, NOW).entries.map((e) => e.id), ['a', 'b', 'c', 'd']);
  assert.deepEqual(H.queryHistory(h, { since: String(NOW - 3 * HOUR), until: String(NOW - HOUR) }, NOW).entries.map((e) => e.id), ['e']);
  assert.equal(H.queryHistory(h, { outcome: 'bogus' }, NOW).total, 6, 'unknown outcome is ignored');
});

test('queryHistory facets ignore their own filter', () => {
  const r = H.queryHistory(fixture(), { outcome: 'block', tool: 'chatgpt' }, NOW);
  assert.equal(r.total, 2);
  assert.equal(r.facets.outcomes.all, 3, 'chatgpt rows for every outcome');
  assert.equal(r.facets.outcomes.block, 2);
  assert.equal(r.facets.outcomes.warn, 1);
  assert.equal(r.facets.outcomes.override, 1);
  const tools = Object.fromEntries(r.facets.tools.map((t) => [t.tool, t.count]));
  assert.deepEqual(tools, { chatgpt: 2, copilot: 1 }, 'block rows for every tool');
});

test('cursor paging walks newest first with no gaps or repeats', () => {
  const h = [];
  for (let i = 0; i < 23; i++) h.push(entry({ id: `x${String(i).padStart(2, '0')}`, at: NOW - Math.floor(i / 2) * MIN }));
  const seen = [];
  let cursor = null, pages = 0;
  do {
    const r = H.queryHistory(h, { limit: '5', cursor }, NOW);
    seen.push(...r.entries.map((e) => e.id));
    cursor = r.nextCursor;
    pages++;
  } while (cursor && pages < 10);
  assert.equal(pages, 5);
  assert.equal(seen.length, 23);
  assert.equal(new Set(seen).size, 23);
  const ats = seen.map((id) => h.find((e) => e.id === id).at);
  assert.deepEqual(ats, [...ats].sort((a, b) => b - a));
});

test('limit is clamped to 1..500 and a bad cursor starts from the top', () => {
  const h = fixture();
  assert.equal(H.queryHistory(h, { limit: '0' }, NOW).entries.length, 6);
  assert.equal(H.queryHistory(h, { limit: '-3' }, NOW).entries.length, 1);
  assert.equal(H.queryHistory(h, { cursor: '%%%' }, NOW).entries[0].id, 'a');
  assert.equal(H.decodeCursor(H.encodeCursor({ at: 5, id: 'h-1:x' })).id, 'h-1:x');
});

test('computeStats counts the window only, excluding clean scans', () => {
  const s = H.computeStats(fixture(), '24h', NOW);
  assert.equal(s.window, '24h');
  assert.equal(s.events.total, 5);
  assert.deepEqual(s.events.byAction, { block: 2, redact: 1, replace: 0, override: 1, warn: 1, allow: 0 });
  assert.equal(s.findings.total, 6);
  assert.equal(s.findings.topCategories[0].category, 'PAN');
  assert.equal(s.findings.topCategories[0].count, 3);
  assert.equal(s.overrides.total, 2);
  assert.equal(s.overrides.withReason, 1, 'empty reason lists do not count');
  assert.deepEqual(s.overrides.topPolicies.map((p) => p.policyId).sort(), ['pol-infra', 'pol-source-code']);
  assert.equal(s.tools[0].tool, 'chatgpt');
  assert.equal(H.computeStats(fixture(), 'nope', NOW).window, '24h');
  assert.equal(H.computeStats(fixture(), '7d', NOW).events.total, 6);
});

test('CSV quotes every field and neutralises formulas', () => {
  assert.equal(H.csvField('=HYPERLINK("x")'), `"'=HYPERLINK(""x"")"`);
  assert.equal(H.csvField('+1'), `"'+1"`);
  assert.equal(H.csvField('-2'), `"'-2"`);
  assert.equal(H.csvField('@SUM'), `"'@SUM"`);
  assert.equal(H.csvField('plain, text'), '"plain, text"');
  assert.equal(H.csvField(null), '""');

  const csv = H.toCsv(H.exportRows(fixture(), { outcome: 'override' }, NOW));
  const lines = csv.trim().split('\r\n');
  assert.equal(lines.length, 3);
  assert.match(lines[0], /^"time_iso","action","outcome_status"/);
  assert.match(lines[1], /"override".*"1x SourceCode","yes","public snippet"/);
});
