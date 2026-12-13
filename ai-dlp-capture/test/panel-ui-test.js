/**
 * Loads policy.js + panel.js into jsdom with a stubbed chrome API and checks
 * the role gating, the toggle wiring, and the centred stage.
 */
const { JSDOM } = require('jsdom');
const fs = require('fs');
const path = require('path');

// This file lives in test/, the sources it loads live one level up — same
// convention as capture-test.js.
const ROOT = path.join(__dirname, '..');

let pass = 0, fail = 0;
const ok = (name, cond, extra) => {
  if (cond) { pass++; console.log(`  ok   ${name}`); }
  else { fail++; console.log(`  FAIL ${name}${extra ? ' — ' + extra : ''}`); }
};

const POLICIES = [
  { id: 'pol-payment-card', name: 'Payment card numbers', description: 'Cards', category: 'Financial', status: 'active', action: 'block', detectors: ['CreditCard'] },
  { id: 'pol-id', name: 'National identity numbers', description: 'Aadhaar', category: 'Identity', status: 'inactive', action: 'block', detectors: ['Aadhar'] }
];

function boot({ role = 'employee', patchResult = null, policies = POLICIES, historyResponse = null } = {}) {
  const dom = new JSDOM('<!doctype html><html><body></body></html>', {
    pretendToBeVisual: true, url: 'https://chatgpt.com/', runScripts: 'dangerously'
  });
  const { window } = dom;
  const store = { aidlp_role: role };
  const changeListeners = [];
  const sent = [];

  window.chrome = {
    runtime: {
      lastError: null,
      // AI_DLP_HISTORY_ADD is fire-and-forget and arrives with no callback, so
      // this must not assume one.
      sendMessage: (msg, cb) => {
        sent.push(msg);
        setTimeout(() => {
          if (typeof cb !== 'function') return;
          if (msg.type === 'AI_DLP_POLICIES') {
            cb({ ok: true, policies: JSON.parse(JSON.stringify(policies)), version: 3 });
          } else if (msg.type === 'AI_DLP_POLICY_UPDATE') {
            // Echo the patch the way the real server does — it responds with
            // the stored policy, and the client trusts that over its optimistic
            // edit. A stub that echoed the OLD values would make a successful
            // save look like it silently reverted.
            cb(patchResult || {
              ok: true, version: 4,
              policy: { ...policies.find((p) => p.id === msg.id), ...msg.patch }
            });
          } else if (msg.type === 'AI_DLP_HISTORY_GET' && historyResponse) {
            cb(historyResponse);
          } else cb({ ok: true, entries: [] });
        }, 0);
      }
    },
    storage: {
      local: {
        get: (keys, cb) => cb(Object.fromEntries((Array.isArray(keys) ? keys : [keys]).map(k => [k, store[k]]))),
        set: (obj, cb) => { Object.assign(store, obj); changeListeners.forEach(fn => fn(Object.fromEntries(Object.entries(obj).map(([k, v]) => [k, { newValue: v }])), 'local')); cb && cb(); }
      },
      onChanged: { addListener: (fn) => changeListeners.push(fn) }
    }
  };

  for (const f of ['policy.js', 'panel.js']) {
    const el = window.document.createElement('script');
    el.textContent = fs.readFileSync(path.join(ROOT, f), 'utf8');
    window.document.body.appendChild(el);
  }
  return { window, store, sent, changeListeners };
}

const tick = (window, ms = 30) => new Promise(r => window.setTimeout(r, ms));
const shadow = (window) => window.document.getElementById('__aidlp_console__').shadowRoot;

async function openPolicies(window) {
  window.AIDLP_PANEL.mount();
  await tick(window, 60);
  const root = shadow(window);
  root.querySelector('[data-logo]').dispatchEvent(new window.MouseEvent('click', { bubbles: true }));
  await tick(window);
  root.querySelector('[data-go="policies"]').dispatchEvent(new window.MouseEvent('click', { bubbles: true }));
  await tick(window, 60);
  return shadow(window);
}

(async () => {
  console.log('\nemployee role');
  {
    const { window } = boot({ role: 'employee' });
    const root = await openPolicies(window);
    ok('policies rendered', !!root.querySelector('[data-pol]'));
    ok('no toggles shown', root.querySelectorAll('[data-toggle]').length === 0,
       `found ${root.querySelectorAll('[data-toggle]').length}`);
    ok('no admin banner', !root.querySelector('.rolebar'));
    ok('panel is inside a centred stage', !!root.querySelector('.stage > .panel'));
    ok('flight origin set', !!root.querySelector('.panel').style.getPropertyValue('--fx'));
  }

  console.log('\nadmin role');
  {
    const { window } = boot({ role: 'admin' });
    const root = await openPolicies(window);
    const toggles = root.querySelectorAll('[data-toggle]');
    ok('a toggle per policy', toggles.length === 2, `found ${toggles.length}`);
    ok('admin banner shown', !!root.querySelector('.rolebar'));
    ok('active policy checked', root.querySelector('[data-toggle="pol-payment-card"] input').checked);
    ok('inactive policy unchecked', !root.querySelector('[data-toggle="pol-id"] input').checked);
  }

  console.log('\nadmin toggle saves');
  {
    const { window, sent } = boot({ role: 'admin' });
    const root = await openPolicies(window);
    const input = root.querySelector('[data-toggle="pol-payment-card"] input');
    input.checked = false;
    input.dispatchEvent(new window.Event('change', { bubbles: true }));
    await tick(window, 80);

    const patch = sent.find(m => m.type === 'AI_DLP_POLICY_UPDATE');
    ok('PATCH message sent', !!patch);
    ok('sends correct id + status', patch && patch.id === 'pol-payment-card' && patch.patch.status === 'inactive',
       JSON.stringify(patch));
    ok('enforcement follows immediately', window.AIDLP_POLICY.actionFor('CreditCard') === 'allow',
       window.AIDLP_POLICY.actionFor('CreditCard'));
    ok('confirmation shown', /Saved/.test(shadow(window).querySelector('.savemsg').textContent),
       shadow(window).querySelector('.savemsg').textContent);
  }

  console.log('\ntoggle click does not open the detail view');
  {
    const { window } = boot({ role: 'admin' });
    const root = await openPolicies(window);
    root.querySelector('[data-toggle="pol-payment-card"]')
        .dispatchEvent(new window.MouseEvent('click', { bubbles: true }));
    await tick(window, 40);
    ok('still on the list', !!shadow(window).querySelector('[data-pol]'));
    ok('no detail heading', !shadow(window).querySelector('.dtl-h'));
  }

  console.log('\nfailed save rolls back');
  {
    const { window } = boot({ role: 'admin', patchResult: { ok: false, error: 'HTTP 403' } });
    const root = await openPolicies(window);
    const input = root.querySelector('[data-toggle="pol-payment-card"] input');
    input.checked = false;
    input.dispatchEvent(new window.Event('change', { bubbles: true }));
    await tick(window, 80);

    const r = window.AIDLP_POLICY.policies();
    ok('status rolled back', r.list.find(p => p.id === 'pol-payment-card').status === 'active',
       r.list.find(p => p.id === 'pol-payment-card').status);
    ok('enforcement rolled back', window.AIDLP_POLICY.actionFor('CreditCard') === 'block');
    ok('switch put back', shadow(window).querySelector('[data-toggle="pol-payment-card"] input').checked);
    ok('error surfaced', /Not saved/.test(shadow(window).querySelector('.savemsg').textContent),
       shadow(window).querySelector('.savemsg').textContent);
  }

  console.log('\nrole change from the popup, panel already open');
  {
    const { window, changeListeners } = boot({ role: 'employee' });
    const root = await openPolicies(window);
    ok('starts with no toggles', root.querySelectorAll('[data-toggle]').length === 0);
    changeListeners.forEach(fn => fn({ aidlp_role: { newValue: 'admin' } }, 'local'));
    await tick(window, 40);
    ok('toggles appear without reload', shadow(window).querySelectorAll('[data-toggle]').length === 2,
       `found ${shadow(window).querySelectorAll('[data-toggle]').length}`);
  }

  console.log('\ntoggle in the detail view');
  {
    const { window } = boot({ role: 'admin' });
    let root = await openPolicies(window);
    root.querySelector('[data-pol="pol-payment-card"]')
        .dispatchEvent(new window.MouseEvent('click', { bubbles: true }));
    await tick(window, 40);
    root = shadow(window);

    ok('detail view open', !!root.querySelector('.dtl-h'));
    ok('toggle rendered in the .kv row', !!root.querySelector('.kv .tgl .track'));
    ok('toggle reflects current status',
       root.querySelector('.kv .tgl input').checked === true);

    // NOTE: the track's rendered WIDTH is asserted in capture-test.js against
    // the stylesheet source, not here — jsdom does not cascade styles into a
    // shadow root, so getComputedStyle returns "auto" for everything inside it.
  }

  console.log('\nclient-side file gate follows the policy');
  {
    const malware = (status, action = 'block') => ([{
      id: 'pol-malware', name: 'Malicious file upload', description: 'x',
      category: 'Files', status, action,
      detectors: ['Infected file', 'Blocked file type']
    }]);

    const load = async (policies) => {
      const { window } = boot({ policies });
      window.AIDLP_PANEL.mount();
      await tick(window, 60);
      return window.AIDLP_POLICY;
    };

    let P = await load(malware('active'));
    ok('blocks .exe while the policy is active',
       P.evaluateFileName('BraveBrowserSetup-BRV010.exe') === 'block',
       P.evaluateFileName('BraveBrowserSetup-BRV010.exe'));
    ok('allows a normal file', P.evaluateFileName('notes.txt') === 'allow');

    // The reported bug: the server stopped rejecting, but the extension kept
    // refusing to send, so the toggle looked like it did nothing.
    P = await load(malware('inactive'));
    ok('allows .exe once the policy is disabled',
       P.evaluateFileName('BraveBrowserSetup-BRV010.exe') === 'allow',
       P.evaluateFileName('BraveBrowserSetup-BRV010.exe'));

    // Active but not blocking must not block either.
    P = await load(malware('active', 'warn'));
    ok('does not block when the action is warn',
       P.evaluateFileName('x.exe') === 'allow', P.evaluateFileName('x.exe'));
    P = await load(malware('active', 'allow'));
    ok('does not block when the action is allow',
       P.evaluateFileName('x.exe') === 'allow', P.evaluateFileName('x.exe'));

    // With no governing policy the local list stays authoritative — failing
    // open here would let executables through whenever the backend is down.
    P = await load([]);
    ok('fails closed when no policy governs the check',
       P.evaluateFileName('x.exe') === 'block', P.evaluateFileName('x.exe'));

    // Same normalisation as the server, or "payload.exe " slips past.
    P = await load(malware('active'));
    ok('normalises trailing dots and spaces',
       P.evaluateFileName('payload.exe ') === 'block', P.evaluateFileName('payload.exe '));
    ok('is case-insensitive', P.evaluateFileName('BAD.EXE') === 'block');
    ok('a name with no extension is allowed', P.evaluateFileName('README') === 'allow');

    ok('exposes the governing policy for history',
       !!P.fileTypePolicy() && P.fileTypePolicy().id === 'pol-malware');
  }

  console.log('\nper-policy action selector');
  {
    const pols = [
      { id: 'pol-contact', name: 'Contact', description: 'x', category: 'Personal data',
        status: 'active', action: 'redact', detectors: ['EMAIL', 'Mobile'] },
      { id: 'pol-malware', name: 'Malicious file upload', description: 'y', category: 'Files',
        status: 'active', action: 'block', detectors: ['Infected file', 'Blocked file type'] }
    ];

    // Employees must not get an editor.
    let { window } = boot({ role: 'employee', policies: pols });
    let root = await openPolicies(window);
    ok('no action selector for employees', root.querySelectorAll('[data-act]').length === 0,
       `found ${root.querySelectorAll('[data-act]').length}`);

    ({ window } = boot({ role: 'admin', policies: pols }));
    root = await openPolicies(window);
    const sels = root.querySelectorAll('[data-act]');
    ok('a selector per policy for admins', sels.length === 2, `found ${sels.length}`);

    const contact = root.querySelector('[data-act="pol-contact"]');
    const opts = [...contact.options].map((o) => o.value);
    ok('text policy offers redact and replace',
       opts.includes('redact') && opts.includes('replace'), JSON.stringify(opts));
    ok('selector reflects the current action', contact.value === 'redact', contact.value);

    // redact/replace cannot work on a file and choosing one stops it blocking.
    const malware = root.querySelector('[data-act="pol-malware"]');
    const mopts = [...malware.options].map((o) => o.value);
    ok('file policy does NOT offer redact/replace',
       !mopts.includes('redact') && !mopts.includes('replace'), JSON.stringify(mopts));
    ok('file policy still offers block', mopts.includes('block'));
  }

  console.log('changing the action saves');
  {
    const pols = [{ id: 'pol-contact', name: 'Contact', description: 'x', category: 'Personal data',
      status: 'active', action: 'redact', detectors: ['EMAIL'] }];
    const { window, sent } = boot({ role: 'admin', policies: pols });
    let root = await openPolicies(window);
    const sel = root.querySelector('[data-act="pol-contact"]');
    sel.value = 'replace';
    sel.dispatchEvent(new window.Event('change', { bubbles: true }));
    await tick(window, 80);

    const patch = sent.find((m) => m.type === 'AI_DLP_POLICY_UPDATE');
    ok('PATCH sent with the new action',
       !!patch && patch.patch.action === 'replace' && patch.patch.status === undefined,
       JSON.stringify(patch && patch.patch));
    ok('local policy set updated',
       window.AIDLP_POLICY.policies().list[0].action === 'replace',
       window.AIDLP_POLICY.policies().list[0].action);
    ok('confirmation shown', /Saved/.test(shadow(window).querySelector('.savemsg').textContent),
       shadow(window).querySelector('.savemsg').textContent);
  }

  console.log('a failed action save rolls back');
  {
    const pols = [{ id: 'pol-contact', name: 'Contact', description: 'x', category: 'Personal data',
      status: 'active', action: 'redact', detectors: ['EMAIL'] }];
    const { window } = boot({ role: 'admin', policies: pols, patchResult: { ok: false, error: 'HTTP 403' } });
    const root = await openPolicies(window);
    const sel = root.querySelector('[data-act="pol-contact"]');
    sel.value = 'replace';
    sel.dispatchEvent(new window.Event('change', { bubbles: true }));
    await tick(window, 80);

    ok('action rolled back', window.AIDLP_POLICY.policies().list[0].action === 'redact',
       window.AIDLP_POLICY.policies().list[0].action);
    ok('dropdown put back', shadow(window).querySelector('[data-act="pol-contact"]').value === 'redact');
    ok('error surfaced', /Not saved/.test(shadow(window).querySelector('.savemsg').textContent));
  }

  console.log('user override is shown, and admins can change it from the detail view');
  {
    const pols = [
      { id: 'pol-contact', name: 'Contact', description: 'x', category: 'Personal data',
        status: 'active', action: 'redact', override: 'justify', detectors: ['EMAIL'] },
      { id: 'pol-malware', name: 'Malware', description: 'x', category: 'Files',
        status: 'active', action: 'block', override: 'never', detectors: ['Infected file'] }];

    const emp = boot({ role: 'employee', policies: pols });
    let root = await openPolicies(emp.window);
    root.querySelector('[data-pol="pol-contact"]').dispatchEvent(new emp.window.MouseEvent('click', { bubbles: true }));
    await tick(emp.window, 40);
    root = shadow(emp.window);
    ok('employee sees the user-override setting', /User override[\s\S]*justify/.test(root.querySelector('.dtl').textContent));
    ok('employee cannot change it', !root.querySelector('[data-ovr]'));

    const { window, sent } = boot({ role: 'admin', policies: pols });
    root = await openPolicies(window);
    root.querySelector('[data-pol="pol-contact"]').dispatchEvent(new window.MouseEvent('click', { bubbles: true }));
    await tick(window, 40);
    root = shadow(window);
    const sel = root.querySelector('[data-ovr="pol-contact"]');
    ok('admin gets an override selector', !!sel && sel.value === 'justify', sel && sel.value);
    sel.value = 'allow';
    sel.dispatchEvent(new window.Event('change', { bubbles: true }));
    await tick(window, 80);
    const patch = sent.find((m) => m.type === 'AI_DLP_POLICY_UPDATE');
    ok('PATCH carries only the override', !!patch && patch.patch.override === 'allow' &&
       patch.patch.action === undefined && patch.patch.status === undefined, JSON.stringify(patch && patch.patch));
    ok('local policy updated', window.AIDLP_POLICY.policies().list[0].override === 'allow');

    root.querySelector('[data-backdetail]').dispatchEvent(new window.MouseEvent('click', { bubbles: true }));
    await tick(window, 40);
    shadow(window).querySelector('[data-pol="pol-malware"]').dispatchEvent(new window.MouseEvent('click', { bubbles: true }));
    await tick(window, 40);
    ok('file policies have no user override', !/User override/.test(shadow(window).querySelector('.dtl').textContent));
  }

  console.log('opening the dropdown does not open the row detail');
  {
    const pols = [{ id: 'pol-contact', name: 'Contact', description: 'x', category: 'Personal data',
      status: 'active', action: 'redact', detectors: ['EMAIL'] }];
    const { window } = boot({ role: 'admin', policies: pols });
    const root = await openPolicies(window);
    root.querySelector('[data-act="pol-contact"]')
        .dispatchEvent(new window.MouseEvent('click', { bubbles: true }));
    await tick(window, 40);
    ok('still on the list', !!shadow(window).querySelector('[data-pol]'));
    ok('no detail heading', !shadow(window).querySelector('.dtl-h'));
  }

  console.log('every action classifies distinctly in history');
  {
    const { window } = boot({ role: 'employee' });
    window.AIDLP_PANEL.mount();
    await tick(window, 60);
    const P = window.AIDLP_POLICY;

    const cases = [
      ['block',   true,  'block',       /Blocked/],
      ['redact',  true,  'redaction',   /Redacted and sent/],
      ['redact',  false, 'redaction',   /Redacted, not sent/],
      ['replace', true,  'replacement', /Replaced and sent/],
      ['replace', false, 'replacement', /Replaced, not sent/],
      ['warn',    true,  'detection',   /Flagged, sent/],
      ['allow',   true,  'detection',   /Allowed by policy/]
    ];

    for (const [action, sent, type, statusRe] of cases) {
      await P.addHistory({ tool: 't', event: 'submit', action, sent,
        items: [{ category: 'EMAIL', count: 1, action }] });
      const list = await P.loadHistory();
      const e = list.entries[0];
      ok(`${action}/${sent ? 'sent' : 'held'} -> ${type}`,
         e.type === type && statusRe.test(e.status), `${e.type} / ${e.status}`);
    }

    // A clean prompt with no findings must stay 'scan', not become a detection.
    await P.addHistory({ tool: 't', event: 'submit', action: 'allow', sent: true, items: [] });
    const list = await P.loadHistory();
    ok('no findings -> clean scan', list.entries[0].type === 'scan', list.entries[0].type);
  }

  console.log('LLM findings: source tags and the offline note');
  {
    const { window } = boot({ role: 'employee' });
    window.AIDLP_PANEL.mount();
    await tick(window, 60);
    const root = shadow(window);
    root.querySelector('[data-logo]').dispatchEvent(new window.MouseEvent('click', { bubbles: true }));
    await tick(window);
    root.querySelector('[data-go="history"]').dispatchEvent(new window.MouseEvent('click', { bubbles: true }));
    await tick(window, 60);

    const record = async (status, at, items) => {
      window.AIDLP_PANEL.record({ tool: 't', event: 'submit', action: 'replace', sent: true, at,
        items, llm: status ? { model: 'gemma3:4b', latencyMs: 9, status } : undefined });
      await tick(window, 80);
      return shadow(window);
    };
    const note = (r) => !!r.querySelector('.body .offline-note');
    const listText = (r) => r.querySelector('.body').textContent;

    let r = await record('ok', 1000, [
      { category: 'PersonName', count: 1, action: 'replace', source: 'llm' },
      { category: 'PAN', count: 1, action: 'replace', source: 'regex' }
    ]);
    ok('LLM finding tagged Gemma (local)', /PersonName \[Gemma \(local\)\]/.test(listText(r)), listText(r));
    ok('regex finding tagged Pattern', /PAN \[Pattern\]/.test(listText(r)), listText(r));
    ok('no offline note while the LLM answers', !note(r));

    r = await record('disabled', 2000, [{ category: 'PAN', count: 1, action: 'replace', source: 'regex' }]);
    ok('llm disabled is not "offline"', !note(r));

    r = await record('down', 3000, [{ category: 'PAN', count: 1, action: 'replace', source: 'regex' }]);
    ok('llm down shows the offline note', note(r) && /LLM offline, pattern checks only/.test(listText(r)));

    r = await record('ok', 4000, [{ category: 'PersonName', count: 1, action: 'replace', source: 'llm' }]);
    ok('the note clears once the LLM answers again', !note(r));

    window.AIDLP_PANEL.record({ tool: 't', event: 'submit', action: 'replace', sent: true, at: 4500,
      items: [{ category: 'PAN', count: 1, action: 'replace', source: 'regex' }],
      llm: { model: 'tiered', latencyMs: 0, status: 'disabled', missingModels: ['gliner', 'minilm'] } });
    await tick(window, 80);
    r = shadow(window);
    const modelNote = r.querySelector('.body .model-note');
    ok('missing local models show a subtle note', !!modelNote && /GLiNER \+ MiniLM model missing/.test(modelNote.textContent),
      modelNote ? modelNote.textContent : listText(r));
    ok('missing models are not shown as "LLM offline"', !note(r));

    r = await record('ok', 4800, [{ category: 'PersonName', count: 1, action: 'replace', source: 'llm' }]);
    ok('the model note clears once the models are back', !r.querySelector('.body .model-note'));

    r = await record(null, 5000, [{ category: 'malware', count: 1, action: 'block' }]);
    ok('a file finding gets no source tag', /malware/.test(listText(r)) && !/malware \[/.test(listText(r)), listText(r));
    ok('footer is the history footer', !!r.querySelector('.foot [data-clear]'));
  }

  console.log('history scope: admin-only server log');
  {
    const openHistory = async (window) => {
      window.AIDLP_PANEL.mount();
      await tick(window, 60);
      const root = shadow(window);
      root.querySelector('[data-logo]').dispatchEvent(new window.MouseEvent('click', { bubbles: true }));
      await tick(window);
      root.querySelector('[data-go="history"]').dispatchEvent(new window.MouseEvent('click', { bubbles: true }));
      await tick(window, 60);
      window.AIDLP_PANEL.record({ tool: 'chatgpt', event: 'submit', action: 'block', sent: false,
        items: [{ category: 'PAN', count: 1, action: 'block' }] });
      await tick(window, 80);
      return shadow(window);
    };

    let { window } = boot({ historyResponse: { ok: true, entries: [], remoteStatus: 'admin-only' } });
    let r = await openHistory(window);
    ok('employee sees "This device\'s history" label', !!r.querySelector('.body .scope-note'), r.querySelector('.body').textContent);
    ok('admin-only is not shown as an outage', !r.querySelector('.body .warnbar'));
    const P = window.AIDLP_POLICY;
    const list = await P.loadHistory();
    ok('loadHistory reports remoteStatus admin-only', list.remoteStatus === 'admin-only', list.remoteStatus);

    ({ window } = boot({ historyResponse: { ok: false, error: 'HTTP 500' } }));
    r = await openHistory(window);
    ok('a real backend failure still shows the warning bar', !!r.querySelector('.body .warnbar'));
    ok('no scope label on failure', !r.querySelector('.body .scope-note'));
  }

  console.log('\nadmin dashboard drawers and custom Ollama policy details');
  {
    const customList = [
      ...POLICIES,
      {
        id: 'pol-custom-codename',
        name: 'Custom Project Codenames',
        description: 'Masks confidential project names',
        category: 'Custom AI Rules',
        status: 'active',
        action: 'replace',
        override: 'justify',
        placeholder: 'CODENAME',
        custom: true,
        llmPrompt: 'Extract internal project codenames like Project Orion verbatim.',
        detectors: ['ProjectCodename']
      }
    ];

    const emp = boot({ role: 'employee', policies: customList });
    const empRoot = await openPolicies(emp.window);
    ok('employee does not see + Ollama Rule button', !empRoot.querySelector('[data-admdrawer="create"]'));

    const adm = boot({ role: 'admin', policies: customList });
    const admRoot = await openPolicies(adm.window);
    ok('admin sees + Ollama Rule button', !!admRoot.querySelector('[data-admdrawer="create"]'));
    ok('admin sees Upload Rules button', !!admRoot.querySelector('[data-admdrawer="upload"]'));
    ok('admin sees Dashboard button', !!admRoot.querySelector('[data-dashboard]'));

    admRoot.querySelector('[data-admdrawer="create"]').dispatchEvent(new adm.window.MouseEvent('click', { bubbles: true }));
    await tick(adm.window, 30);
    ok('clicking + Ollama Rule opens create drawer', !!shadow(adm.window).querySelector('[data-drawer="create"]'));

    shadow(adm.window).querySelector('[data-pol="pol-custom-codename"]')
      .dispatchEvent(new adm.window.MouseEvent('click', { bubbles: true }));
    await tick(adm.window, 30);
    const dtlRoot = shadow(adm.window);
    ok('custom policy detail renders Ollama Extraction Rule',
      /Extract internal project codenames/.test(dtlRoot.querySelector('.body').textContent));
    ok('custom policy detail renders Placeholder badge',
      /\[CODENAME_xxxxxx\]/.test(dtlRoot.querySelector('.body').textContent));
    ok('custom policy detail offers Delete button for admin',
      !!dtlRoot.querySelector('[data-delpol="pol-custom-codename"]'));
  }

  console.log('\nautomatic policy refresh on tab focus and storage sync');
  {
    const livePolicies = JSON.parse(JSON.stringify(POLICIES));
    const { window, changeListeners } = boot({ role: 'employee', policies: livePolicies });
    await openPolicies(window);
    ok('starts with 2 policies', shadow(window).querySelectorAll('[data-pol]').length === 2);

    // Simulate admin adding a policy in the /admin console and user focusing the AI tab.
    livePolicies.push({
      id: 'pol-live-demo', name: 'Live Demo Policy', description: 'Added live',
      category: 'Custom', status: 'active', action: 'block', detectors: ['LiveDetector']
    });
    window.chrome.runtime.sendMessage = (msg, cb) => {
      setTimeout(() => {
        if (typeof cb === 'function' && msg.type === 'AI_DLP_POLICIES') {
          cb({ ok: true, policies: JSON.parse(JSON.stringify(livePolicies)), version: 9 });
        }
      }, 0);
    };

    window.dispatchEvent(new window.Event('focus'));
    await tick(window, 60);
    ok('tab focus refreshes policies automatically', window.AIDLP_POLICY.policies().version === 9);
    ok('open policies panel re-renders automatically without manual Refresh',
      shadow(window).querySelectorAll('[data-pol]').length === 3);

    // Simulate popup policy update broadcasting aidlp_policy_sync via storage.
    livePolicies[2].action = 'replace';
    window.chrome.runtime.sendMessage = (msg, cb) => {
      setTimeout(() => {
        if (typeof cb === 'function' && msg.type === 'AI_DLP_POLICIES') {
          cb({ ok: true, policies: JSON.parse(JSON.stringify(livePolicies)), version: 10 });
        }
      }, 0);
    };
    changeListeners.forEach((fn) => fn({ aidlp_policy_sync: { newValue: { version: 10, at: Date.now() } } }, 'local'));
    await tick(window, 60);
    ok('storage sync signal refreshes policies automatically',
      window.AIDLP_POLICY.actionFor('LiveDetector') === 'replace');
  }

  console.log(`\n${pass} passed, ${fail} failed`);
  process.exit(fail ? 1 : 0);
})();
