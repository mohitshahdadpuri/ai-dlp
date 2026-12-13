'use strict';
// Unit tests for the console's browser-free modules (ESM, loaded via import()).
const test = require('node:test');
const assert = require('node:assert/strict');

const load = (p) => import(require('node:url').pathToFileURL(require('path').resolve(__dirname, '..', 'public', 'admin', 'js', p)).href);

test('html`` escapes interpolations and composes nested templates', async () => {
  const { html, esc, raw } = await load('ui.js');
  const evil = '<img src=x onerror="alert(1)">\'';
  assert.equal(String(html`<b>${evil}</b>`), '<b>&lt;img src=x onerror=&quot;alert(1)&quot;&gt;&#39;</b>');
  assert.equal(String(html`<a title="${'"x"'}">${html`<i>${'&'}</i>`}</a>`), '<a title="&quot;x&quot;"><i>&amp;</i></a>');
  assert.equal(String(html`${[1, html`<br>`, '<']}`), '1<br>&lt;');
  assert.equal(String(html`${null}${undefined}${false}${true}${0}`), '0', 'null/undefined/booleans render nothing, 0 renders');
  assert.equal(String(html`${raw('<hr>')}`), '<hr>');
  assert.equal(esc(null), '');
});

test('timeAgo, clock/day helpers and tool names', async () => {
  const { timeAgo, day, toolName, eventName } = await load('ui.js');
  const now = Date.UTC(2026, 10, 20, 12);
  assert.equal(timeAgo(now - 10e3, now), 'just now');
  assert.equal(timeAgo(now - 5 * 60e3, now), '5 min ago');
  assert.equal(timeAgo(new Date(now - 3 * 3600e3).toISOString(), now), '3 h ago');
  assert.equal(timeAgo(now - 2 * 86400e3, now), '2 d ago');
  assert.equal(timeAgo('not a date', now), '');
  assert.equal(day(now - 60e3, now), 'Today');
  assert.equal(day(now - 86400e3, now), 'Yesterday');
  assert.equal(toolName('chatgpt'), 'ChatGPT');
  assert.equal(toolName('policy:chat.example.com'), 'chat.example.com');
  assert.equal(toolName(''), 'Unknown');
  assert.equal(eventName('input-idle'), 'Typing');
  assert.equal(eventName('weird'), 'weird');
});

test('parseHash resolves registered routes only', async () => {
  const { parseHash } = await load('router.js');
  const all = { overview: 1, policies: 1, editor: 1, import: 1, audit: 1 };
  assert.deepEqual(parseHash('#/policies?kind=ai&q=pan', all), { name: 'policies', params: {}, query: { kind: 'ai', q: 'pan' }, path: '/policies' });
  assert.deepEqual(parseHash('#/policies/pol%2Fx', all).params, { id: 'pol/x' });
  assert.deepEqual(parseHash('#/policies/new', all), { name: 'editor', params: { id: null }, query: {}, path: '/policies/new' });
  assert.deepEqual(parseHash('#/policies/pol-a/edit', all).params, { id: 'pol-a' });
  assert.equal(parseHash('#/audit?outcome=block', all).query.outcome, 'block');
  assert.equal(parseHash('#/nope', all), null);
  assert.equal(parseHash('', all), null);
  assert.equal(parseHash('#/audit', { policies: 1 }), null, 'unregistered view');
  assert.equal(parseHash('#/policies/%E0%A4%A', all), null, 'bad escape');
});

test('safeNext only returns to a registered console route', async () => {
  const { safeNext } = await load('router.js');
  const all = { overview: 1, policies: 1, editor: 1, import: 1, audit: 1, login: 1 };
  assert.equal(safeNext('/audit?outcome=block', all), '/audit?outcome=block');
  assert.equal(safeNext('/policies/pol-a', all), '/policies/pol-a');
  assert.equal(safeNext('https://evil.example', all), '/overview');
  assert.equal(safeNext('//evil.example/x', all), '/overview');
  assert.equal(safeNext('/login', all), '/overview', 'never back to sign-in');
  assert.equal(safeNext('/nope', all), '/overview');
  assert.equal(safeNext('', all), '/overview');
  assert.equal(safeNext(undefined, all, '/audit'), '/audit');
});

test('parseHash knows the sign-in route', async () => {
  const { parseHash } = await load('router.js');
  assert.deepEqual(parseHash('#/login?next=%2Faudit', { login: 1 }), { name: 'login', params: {}, query: { next: '/audit' }, path: '/login' });
});
