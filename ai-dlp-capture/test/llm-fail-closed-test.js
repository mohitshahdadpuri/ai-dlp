/**
 * When the on-device LLM does not answer (timeout / unreachable), a prompt
 * must not go out as "clean": regex alone cannot see names or addresses.
 * policy.js evaluate() blocks it while any AI policy would have acted.
 */
const { JSDOM } = require('jsdom');
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..');
let pass = 0, fail = 0;
const ok = (n, c, x) => { if (c) { pass++; console.log(`  ok   ${n}`); } else { fail++; console.log(`  FAIL ${n}${x ? ' — ' + x : ''}`); } };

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
const settle = (w, ms = 40) => new Promise((r) => w.setTimeout(r, ms));

const AI_POLICY = { id: 'pol-pii-personal', name: 'Personal names (AI)', status: 'active',
  action: 'replace', detectors: ['PersonName', 'Address'] };
const REGEX_POLICY = { id: 'pol-contact', name: 'Contact', status: 'active', action: 'replace', detectors: ['EMAIL'] };
const clean = (status) => [{ ok: true, kind: 'text', danger: false, matches: [], llm: { status, model: 'gemma3:4b' } }];

(async () => {
  console.log('\nLLM failure fails closed');
  {
    const w = loadPolicy([AI_POLICY, REGEX_POLICY]);
    w.AIDLP_POLICY.refreshPolicies();
    await settle(w);

    for (const status of ['timeout', 'down']) {
      const r = w.AIDLP_POLICY.evaluate(clean(status));
      ok(`llm=${status}: not sent`, r.send === false);
      ok(`llm=${status}: flagged unavailable`, r.llmUnavailable === true);
      ok(`llm=${status}: blocked item names the AI policy`,
        r.blocked.length === 1 && r.blocked[0].policyId === 'pol-pii-personal' &&
        /AI check unavailable/.test(r.blocked[0].category), JSON.stringify(r.blocked));
    }
    for (const status of ['ok', 'disabled']) {
      const r = w.AIDLP_POLICY.evaluate(clean(status));
      ok(`llm=${status}: clean prompt is sent`, r.send === true && r.blocked.length === 0);
    }
    const noLlm = w.AIDLP_POLICY.evaluate([{ ok: true, kind: 'text', danger: false, matches: [] }]);
    ok('no llm field (older host): unchanged', noLlm.send === true);
  }

  console.log('\nmissing local models fail closed');
  {
    const w = loadPolicy([AI_POLICY, REGEX_POLICY]);
    w.AIDLP_POLICY.refreshPolicies();
    await settle(w);
    // The host now reports a missing GLiNER/MiniLM model as 'down'; an older
    // host said 'disabled' and listed the model in missingModels.
    const old = [{ ok: true, kind: 'text', danger: false, matches: [],
      llm: { status: 'disabled', model: 'tiered', missingModels: ['gliner'] } }];
    const r = w.AIDLP_POLICY.evaluate(old);
    ok('disabled + missingModels (older host): not sent', r.send === false && r.llmUnavailable === true);
    const none = [{ ok: true, kind: 'text', danger: false, matches: [],
      llm: { status: 'disabled', model: 'tiered', missingModels: [] } }];
    ok('disabled with no missing models: sent', w.AIDLP_POLICY.evaluate(none).send === true);
  }

  console.log('\nfailed scans are held by default');
  {
    const w = loadPolicy([REGEX_POLICY]);
    w.AIDLP_POLICY.refreshPolicies();
    await settle(w);
    ok('failOpen defaults to false', w.AIDLP_POLICY.get().failOpen === false);
    for (const [label, verdicts] of [
      ['no verdict (scan timed out)', [null]],
      ['host error', [{ ok: false, kind: 'text', error: 'local host unavailable' }]]
    ]) {
      const r = w.AIDLP_POLICY.evaluate(verdicts);
      ok(`${label}: unscanned and not sent`, r.unscanned === true && r.send === false);
    }
  }

  console.log('\nno enforcing AI policy -> a dead model costs nothing');
  {
    const w = loadPolicy([{ ...AI_POLICY, action: 'warn' }, REGEX_POLICY]);
    w.AIDLP_POLICY.refreshPolicies();
    await settle(w);
    const r = w.AIDLP_POLICY.evaluate(clean('timeout'));
    ok('warn-only AI policy: sent', r.send === true && !r.llmUnavailable);

    const w2 = loadPolicy([{ ...AI_POLICY, status: 'inactive' }, REGEX_POLICY]);
    w2.AIDLP_POLICY.refreshPolicies();
    await settle(w2);
    ok('inactive AI policy: sent', w2.AIDLP_POLICY.evaluate(clean('down')).send === true);
  }

  console.log('\ncustom AI rule counts as an AI policy');
  {
    const w = loadPolicy([{ id: 'pol-custom-x', name: 'Codenames', status: 'active', action: 'block',
      custom: true, llmPrompt: 'internal project codenames', detectors: ['CodeName'] }]);
    w.AIDLP_POLICY.refreshPolicies();
    await settle(w);
    const r = w.AIDLP_POLICY.evaluate(clean('timeout'));
    ok('custom rule: blocked', r.send === false && r.blocked[0].policyId === 'pol-custom-x');
  }

  console.log(`\n${pass} passed, ${fail} failed`);
  process.exit(fail ? 1 : 0);
})();
