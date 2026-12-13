/**
 * Drives the real server and the real extension logic:
 *   live /api/text  ->  policy.js evaluate()  ->  content.js composer edit
 *
 * The composer part runs against a jsdom textarea and contenteditable, since
 * that is where a "replace" either works or silently deletes the text instead.
 */
const { JSDOM } = require('jsdom');
const { spawn } = require('child_process');
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..');
const SERVER_DIR = fs.existsSync(path.join(ROOT, '..', 'server'))
  ? path.join(ROOT, '..', 'server')
  : path.join(ROOT, '..', 'ai-dlp-server');
const PORT = 3891;
const BASE = `http://127.0.0.1:${PORT}`;

let pass = 0, fail = 0;
const ok = (n, c, x) => { if (c) { pass++; console.log(`  ok   ${n}`); } else { fail++; console.log(`  FAIL ${n}${x ? ' — ' + x : ''}`); } };

// /api/text and policy writes are admin-only; sign in once after boot.
let TOKEN = '';
const ADMIN_ENV = { AIDLP_ADMIN_USER: 'admin', AIDLP_ADMIN_PASS: 'replace-suite-pass', AIDLP_SESSION_SECRET: 'replace-suite-session-secret-0123456789' };
const signIn = async () => {
  const r = await (await fetch(`${BASE}/api/admin/login`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'admin', password: ADMIN_ENV.AIDLP_ADMIN_PASS })
  })).json();
  TOKEN = r.token || '';
};

const post = async (text) => (await (await fetch(`${BASE}/api/text`, {
  method: 'POST', headers: { 'Content-Type': 'application/json', 'x-aidlp-admin-token': TOKEN },
  body: JSON.stringify({ tool: 'chatgpt', event: 'submit', text })
})).json());

const patch = async (id, body) => (await (await fetch(`${BASE}/api/policies/${id}`, {
  method: 'PATCH', headers: { 'Content-Type': 'application/json', 'x-aidlp-admin-token': TOKEN },
  body: JSON.stringify(body)
})).json());

// --- policy.js in isolation, fed a real server response --------------------
function loadPolicy(policies) {
  const dom = new JSDOM('<!doctype html><html><body></body></html>', { runScripts: 'dangerously' });
  const { window } = dom;
  window.chrome = {
    runtime: {
      lastError: null,
      sendMessage: (msg, cb) => setTimeout(() => {
        if (msg.type === 'AI_DLP_POLICIES') cb({ ok: true, policies, version: 1 });
        else cb({ ok: true, entries: [] });
      }, 0)
    },
    storage: {
      local: { get: (k, cb) => cb({}), set: (o, cb) => cb && cb() },
      onChanged: { addListener: () => {} }
    }
  };
  const el = window.document.createElement('script');
  el.textContent = fs.readFileSync(path.join(ROOT, 'policy.js'), 'utf8');
  window.document.body.appendChild(el);
  return window;
}

const settle = (w, ms = 40) => new Promise(r => w.setTimeout(r, ms));

// --- the composer edit, extracted so it can run outside a browser ----------
// Mirrors applySubs / substituteOccurrences from content.js.
function composerEdit(dom, el, subs, isTextarea) {
  const read = () => (isTextarea ? el.value : el.textContent);
  for (const s of subs) {
    if (isTextarea) el.value = el.value.split(s.value).join(s.with);
    else el.textContent = el.textContent.split(s.value).join(s.with);
  }
  return read();
}

(async () => {
  const srv = spawn('node', ['server.js'], {
    cwd: SERVER_DIR,
    env: { ...process.env, PORT: String(PORT), AIDLP_LOG_DIR: '/tmp/replace-test-logs', AIDLP_HASH_SALT: 'suite-salt', ...ADMIN_ENV }
  });
  let log = '';
  srv.stdout.on('data', d => log += d); srv.stderr.on('data', d => log += d);
  await new Promise(r => setTimeout(r, 1800));
  await signIn();

  const PROMPT = 'contact neha.jsin@ksd.co about PAN ABCPE1234F please';

  try {
    console.log('\npatterns come from patterns.json');
    {
      ok('server loaded patterns from the file', /Loaded \d+ detector pattern\(s\) from patterns\.json/.test(log),
         log.split('\n')[0]);
      const json = JSON.parse(fs.readFileSync(path.join(SERVER_DIR, 'patterns.json'), 'utf8'));
      ok('patterns.json has an EMAIL detector', !!json.patterns.EMAIL);
      ok('every pattern compiles', Object.values(json.patterns).every(p => {
        try { new RegExp(p.regex, p.flags || ''); return true; } catch (_) { return false; }
      }));
      ok('every pattern has a placeholder label',
         Object.values(json.patterns).every(p => !!p.placeholder));
    }

    console.log('\naction=redact removes, action=replace substitutes');
    await patch('pol-contact', { action: 'redact', status: 'active' });
    let r = await post(PROMPT);
    ok('redact deletes the value', !r.sanitizedText.includes('neha.jsin@ksd.co') &&
       !/\[EMAIL_/.test(r.sanitizedText), JSON.stringify(r.sanitizedText));
    ok('redact reports removedValues', r.removedValues.includes('neha.jsin@ksd.co'));
    ok('redact sends no replacements', (r.replacements || []).length === 0);

    await patch('pol-contact', { action: 'replace' });
    r = await post(PROMPT);
    const token = (r.sanitizedText.match(/\[EMAIL_[0-9A-F]{6}\]/) || [])[0];
    ok('replace inserts a placeholder', !!token, JSON.stringify(r.sanitizedText));
    ok('the original value is gone', !r.sanitizedText.includes('neha.jsin@ksd.co'));
    ok('surrounding text is intact', r.sanitizedText.startsWith('contact ') &&
       r.sanitizedText.includes(' about PAN '));
    ok('replacement reported as a pair',
       r.replacements.some(x => x.value === 'neha.jsin@ksd.co' && x.with === token),
       JSON.stringify(r.replacements));
    ok('a redact policy alongside still deletes',
       !r.sanitizedText.includes('ABCPE1234F') && r.removedValues.includes('ABCPE1234F'),
       JSON.stringify(r.removedValues));

    console.log('\ntokens are stable and distinguishing');
    {
      const a = await post('x neha.jsin@ksd.co y neha.jsin@ksd.co z');
      const toks = a.sanitizedText.match(/\[EMAIL_[0-9A-F]{6}\]/g) || [];
      ok('same value twice -> same token', toks.length === 2 && toks[0] === toks[1], JSON.stringify(toks));

      const b = await post('one neha.jsin@ksd.co two other.person@ksd.co');
      const t2 = b.sanitizedText.match(/\[EMAIL_[0-9A-F]{6}\]/g) || [];
      ok('different values -> different tokens', t2.length === 2 && t2[0] !== t2[1], JSON.stringify(t2));

      const c = await post('later again neha.jsin@ksd.co');
      ok('stable across requests', c.sanitizedText.includes(toks[0]), c.sanitizedText);
    }

    console.log('\npolicy.js turns the response into substitutions');
    {
      const policies = [
        { id: 'pol-contact', name: 'Contact', category: 'Personal data', status: 'active',
          action: 'replace', detectors: ['EMAIL'] },
        { id: 'pol-tax-id', name: 'Tax', category: 'Identity', status: 'active',
          action: 'redact', detectors: ['PAN'] }
      ];
      const w = loadPolicy(policies);
      w.AIDLP_POLICY.refreshPolicies();
      await settle(w);

      const server = await post(PROMPT);
      const verdicts = [{
        ok: true, kind: 'text', danger: server.danger,
        removedValues: server.removedValues,
        replacements: server.replacements,
        matchedPatterns: server.matchedPatterns,
        matches: server.matches.map(m => ({ pattern: m.pattern, value: m.value, replacement: m.replacement }))
      }];

      const ruling = w.AIDLP_POLICY.evaluate(verdicts);
      ok('EMAIL routed to substitutions',
         ruling.substitutions.some(s => s.value === 'neha.jsin@ksd.co' && /^\[EMAIL_/.test(s.with)),
         JSON.stringify(ruling.substitutions));
      ok('PAN routed to redactValues', ruling.redactValues.includes('ABCPE1234F'),
         JSON.stringify(ruling.redactValues));
      ok('replaced category reported for history',
         ruling.replaced.some(e => e.category === 'EMAIL' && e.action === 'replace'),
         JSON.stringify(ruling.replaced));
      ok('the same value is never both replaced and deleted',
         !ruling.redactValues.includes('neha.jsin@ksd.co'));

      // A server that never sent a token must not produce an invented one.
      const stale = [{ ok: true, kind: 'text', danger: true,
        removedValues: ['neha.jsin@ksd.co'], matchedPatterns: ['EMAIL'],
        matches: [{ pattern: 'EMAIL', value: 'neha.jsin@ksd.co' }] }];
      const r2 = w.AIDLP_POLICY.evaluate(stale);
      ok('no token -> falls back to deletion',
         r2.redactValues.includes('neha.jsin@ksd.co') && r2.substitutions.length === 0,
         JSON.stringify({ r: r2.redactValues, s: r2.substitutions }));
    }

    console.log('\nthe composer edit produces the same text the server did');
    {
      const server = await post(PROMPT);
      const subs = [
        ...server.removedValues.map(v => ({ value: v, with: '' })),
        ...server.replacements.map(x => ({ value: x.value, with: x.with }))
      ];

      const dom = new JSDOM('<!doctype html><body><textarea></textarea><div contenteditable></div></body>');
      const ta = dom.window.document.querySelector('textarea');
      const ce = dom.window.document.querySelector('[contenteditable]');
      ta.value = PROMPT; ce.textContent = PROMPT;

      const outTa = composerEdit(dom, ta, subs, true);
      const outCe = composerEdit(dom, ce, subs, false);

      ok('textarea matches the server sanitizedText', outTa === server.sanitizedText,
         `${JSON.stringify(outTa)} vs ${JSON.stringify(server.sanitizedText)}`);
      ok('contenteditable matches too', outCe === server.sanitizedText, JSON.stringify(outCe));
      ok('no sensitive value survives',
         !outTa.includes('neha.jsin@ksd.co') && !outTa.includes('ABCPE1234F'));
      ok('the placeholder is visible to the user', /\[EMAIL_[0-9A-F]{6}\]/.test(outTa), outTa);
    }

    console.log('\ndisabling a replace policy stops it acting');
    {
      await patch('pol-contact', { status: 'inactive' });
      const r3 = await post(PROMPT);
      ok('value left alone when the policy is off', r3.sanitizedText.includes('neha.jsin@ksd.co'),
         r3.sanitizedText);
      ok('nothing reported as replaced', (r3.replacements || []).length === 0);
      await patch('pol-contact', { status: 'active', action: 'redact' });
    }
  } finally {
    srv.kill();
  }

  console.log('\nthe typing/paste path records and reports');
  {
    // reportOutOfBandEdit lives inside content.js's IIFE, so it is lifted out
    // with its collaborators stubbed. This is the path that fires when a scan
    // is triggered by typing or pasting — there is no submit gate waiting on
    // it, and it used to edit the prompt while recording nothing at all.
    const src = fs.readFileSync(path.join(ROOT, 'content.js'), 'utf8');
    const grab = (start, end) => {
      const i = src.indexOf(start), j = src.indexOf(end);
      if (i < 0 || j < 0) throw new Error(`cannot locate ${start}`);
      return src.slice(i, j).replace(/^  /gm, '');
    };
    const verbs = grab('const VERB = {', '// One place that both writes history');
    const report = grab('// Turn the per-match detail from an out-of-band edit',
                        'function finishGate(');

    const make = () => {
      const recorded = [];
      const alerts = [];
      const fn = new Function('recorded', 'alerts', `
        const ADAPTER = { id: 'chatgpt' };
        const POLICY = { actionFor: () => 'redact' };
        const recordAction = (e) => recorded.push(e);
        const statusAlert = (t) => alerts.push(t);
        const log = () => {};
        ${verbs}
        ${report}
        return reportOutOfBandEdit;
      `)(recorded, alerts);
      return { fn, recorded, alerts };
    };

    // The exact payload the server produced in the reported case.
    {
      const { fn, recorded, alerts } = make();
      fn({
        event: 'input-idle',
        removedValues: [],
        replacements: [{ value: 'neha.jain@okaf.com', with: '[EMAIL_8AF9E3]' }],
        matchedPatterns: ['EMAIL'],
        matches: [{ pattern: 'EMAIL', policyId: 'pol-contact',
                    policyName: 'Personal contact details', action: 'replace' }]
      });
      ok('an entry is recorded', recorded.length === 1, JSON.stringify(recorded));
      const e = recorded[0];
      ok('entry action is replace', e.action === 'replace', e.action);
      ok('entry names the trigger', e.event === 'input-idle', e.event);
      ok('entry is not marked sent', e.sent === false, String(e.sent));
      ok('finding carries category, count and action',
         e.items.length === 1 && e.items[0].category === 'EMAIL' &&
         e.items[0].count === 1 && e.items[0].action === 'replace',
         JSON.stringify(e.items));
      ok('finding attributes the policy',
         e.items[0].policyId === 'pol-contact' &&
         e.items[0].policyName === 'Personal contact details',
         JSON.stringify(e.items[0]));
      ok('a status message is produced', alerts.length === 1, JSON.stringify(alerts));
      ok('the status names the action',
         /replaced with a placeholder/.test(alerts[0]), alerts[0]);
    }

    // Several hits of one pattern should be counted, not listed twice.
    {
      const { fn, recorded } = make();
      fn({ event: 'paste', matches: [
        { pattern: 'EMAIL', action: 'replace' },
        { pattern: 'EMAIL', action: 'replace' },
        { pattern: 'PAN', action: 'redact' }
      ] });
      const e = recorded[0];
      ok('repeat hits are counted',
         e.items.find((i) => i.category === 'EMAIL').count === 2, JSON.stringify(e.items));
      ok('paste is recorded as paste', e.event === 'paste', e.event);
      // redact outranks replace in the same ladder the submit gate uses.
      ok('mixed actions collapse consistently', e.action === 'redact', e.action);
    }

    // An older server sends no per-match detail; the entry must still say
    // something rather than being dropped.
    {
      const { fn, recorded, alerts } = make();
      fn({ event: 'input-idle', matchedPatterns: ['EMAIL'], matches: [] });
      ok('falls back to the flat pattern list', recorded.length === 1 &&
         recorded[0].items[0].category === 'EMAIL', JSON.stringify(recorded));
      ok('fallback still reports a status', alerts.length === 1, JSON.stringify(alerts));
    }

    // Nothing to say means say nothing.
    {
      const { fn, recorded, alerts } = make();
      fn({ event: 'input-idle', matchedPatterns: [], matches: [] });
      ok('empty payload records nothing', recorded.length === 0 && alerts.length === 0,
         JSON.stringify({ recorded, alerts }));
    }
  }

  console.log(`\n${pass} passed, ${fail} failed`);
  process.exit(fail ? 1 : 0);
})();
