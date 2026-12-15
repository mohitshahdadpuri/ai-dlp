/**
 * Tests for on-device PROMPT scanning — native.js scanText(), its routing in
 * background.js, and the policy set policy.js hands the engine.
 *
 *   node test/native-text-test.js
 *
 * The property everything here protects: prompt text is scanned on this
 * machine and is never sent to the DLP server — not on the happy path, and
 * not as a "fallback" when the local host is missing or broken.
 *
 * Runs the REAL native.js / background.js / policy.js against a fake
 * native-messaging host that, unlike the one in native-host-test.js, gives
 * every connectNative() its own port, as Chrome does (one host process each).
 */
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const ROOT = path.join(__dirname, '..');
const NATIVE_SRC = fs.readFileSync(path.join(ROOT, 'native.js'), 'utf8');
const BACKGROUND_SRC = fs.readFileSync(path.join(ROOT, 'background.js'), 'utf8');
const POLICY_SRC = fs.readFileSync(path.join(ROOT, 'policy.js'), 'utf8');
const CONTENT_SRC = fs.readFileSync(path.join(ROOT, 'content.js'), 'utf8');

let failures = 0;
function check(name, cond, detail = '') {
  console.log(`${cond ? 'PASS' : 'FAIL'}  ${name}${detail ? ' — ' + detail : ''}`);
  if (!cond) failures++;
}
const wait = (ms) => new Promise((r) => setTimeout(r, ms));

/** What the Rust host answers for a prompt containing a PAN. */
function panVerdict(id) {
  return {
    type: 'scan_text', id, success: true, engine: 'native', danger: true,
    message: 'Sensitive data found and removed',
    matchedPatterns: ['PAN'],
    removedValues: ['ABCPD1234E'], replacements: [],
    matches: [{ pattern: 'PAN', value: 'ABCPD1234E', start: 10, end: 20,
      policyId: 'pol-tax-id', policyName: 'Tax identifiers', action: 'redact' }],
    warnings: [], allowedByPolicy: [], sanitizedText: 'my PAN is ',
  };
}

/** What the Rust host answers for an LLM + regex mixed finding (LLM findings contract). */
function llmVerdict(id) {
  return {
    type: 'scan_text', id, success: true, engine: 'native', danger: true,
    message: 'Sensitive data found and replaced',
    matchedPatterns: ['PersonName', 'PAN'],
    // As the host sends it: replaced values are in `replacements` only;
    // `removedValues` lists what a remove/redact policy stripped.
    removedValues: [],
    replacements: [
      { value: 'Ravi Kumar', with: '[PERSONNAME_3f9a1c]' },
      { value: 'ABCDE1234F', with: '[PAN_8b21d0]' }
    ],
    matches: [
      { pattern: 'PersonName', value: 'Ravi Kumar', start: 5, end: 15,
        action: 'replace', replacement: '[PERSONNAME_3f9a1c]', source: 'llm',
        policyId: null, policyName: null },
      { pattern: 'PAN', value: 'ABCDE1234F', start: 52, end: 62,
        action: 'replace', replacement: '[PAN_8b21d0]', source: 'regex',
        policyId: 'pol-tax-id', policyName: 'Tax identifiers' }
    ],
    warnings: [], allowedByPolicy: [],
    sanitizedText: 'Send [PERSONNAME_3f9a1c] file to 14 Marine Drive, PAN [PAN_8b21d0]',
    llm: { model: 'gemma3:4b', latencyMs: 1420, status: 'ok' }
  };
}

/** What the Rust host answers when LLM is down or timed out (regex results with llm status). */
function llmStatusVerdict(id, status, latencyMs = 50) {
  return {
    type: 'scan_text', id, success: true, engine: 'native', danger: true,
    message: 'Sensitive data found and removed',
    matchedPatterns: ['PAN'],
    removedValues: ['ABCDE1234F'], replacements: [],
    matches: [{ pattern: 'PAN', value: 'ABCDE1234F', start: 10, end: 20,
      policyId: 'pol-tax-id', policyName: 'Tax identifiers', action: 'redact', source: 'regex' }],
    warnings: [], allowedByPolicy: [], sanitizedText: 'my PAN is ',
    llm: { model: 'gemma3:4b', latencyMs, status }
  };
}

/**
 * A fake host. Every connectNative() opens a separate port with its own state.
 *   textReply(m)  -> the reply to a scan_text, or null to stay silent
 *   holdUploads   -> never answer upload_end (a file job that runs for ever)
 */
function makeHost({
  textReply = (m) => panVerdict(m.id),
  holdUploads = false,
  notRegistered = false,
  reverse = false,
} = {}) {
  const seen = { connects: 0, text: [], fileTypes: [] };
  let sandboxRef = null;

  function connectNative() {
    seen.connects++;
    let open = true;
    let msgFns = [];
    let discFns = [];
    const queued = [];
    const emit = (m) => setTimeout(() => open && msgFns.forEach((fn) => fn(m)), 0);

    const port = {
      postMessage(m) {
        if (!open) return;
        if (m.type === 'scan_text') {
          seen.text.push(m);
          const r = textReply(m);
          if (!r) return;
          if (reverse) { queued.push(r); if (queued.length === 2) queued.reverse().forEach(emit); return; }
          return emit(r);
        }
        seen.fileTypes.push(m.type);
        if (m.type === 'config') return emit({ type: 'config', id: m.id, maxSizeBytes: 1e9, modes: ['mask'], capabilities: ['sanitize', 'scan_text'] });
        if (m.type === 'upload_begin') return emit({ type: 'upload_ready', id: m.id });
        if (m.type === 'upload_end' && holdUploads) return;   // the file job never finishes
      },
      onMessage: { addListener(fn) { msgFns.push(fn); } },
      onDisconnect: { addListener(fn) { discFns.push(fn); } },
      disconnect() { open = false; msgFns = []; discFns = []; },
    };

    if (notRegistered) {
      setTimeout(() => {
        open = false;
        sandboxRef.chrome.runtime.lastError = { message: 'Specified native messaging host not found.' };
        discFns.forEach((fn) => fn());
        sandboxRef.chrome.runtime.lastError = null;
      }, 0);
    }
    return port;
  }

  return { seen, connectNative, bind(sb) { sandboxRef = sb; } };
}

function load(hostOpts = {}, { withBackground = false, noNative = false } = {}) {
  const host = makeHost(hostOpts);
  const fetches = [];
  const tabMessages = [];

  // Timers of 8s or more (the text timeout) run in 30ms, so the timeout path
  // is testable without an 8-second wait. Shorter ones run as written.
  const fastTimeout = (fn, ms, ...a) => setTimeout(fn, ms >= 8000 ? 30 : ms, ...a);

  const sandbox = {
    console: { log() {}, warn() {}, error() {} },
    setTimeout: fastTimeout, clearTimeout, setInterval, clearInterval,
    Promise, Map, Set, JSON, Math, Date, String, Number, Array, Object, Boolean,
    RegExp, Error, Uint8Array, Blob, URL, AbortController,
    // Any network call at all from the text path is a failure; record it.
    fetch: async (url, init) => { fetches.push({ url: String(url), body: init && init.body }); throw new Error('network is off in this test'); },
    btoa: (s) => Buffer.from(s, 'binary').toString('base64'),
    atob: (s) => Buffer.from(s, 'base64').toString('binary'),
    indexedDB: null,
    importScripts() {},
    chrome: {
      runtime: {
        id: 'abcdefghijklmnopabcdefghijklmnop',
        lastError: null,
        connectNative: (name) => host.connectNative(name),
        onMessage: { addListener(fn) { sandbox.__onMessage = fn; } },
        onConnect: { addListener() {} },
        sendMessage: async () => undefined,
      },
      storage: {
        local: { get: async () => ({}), set: async () => {} },
        session: { get: async () => ({}), set: async () => {} },
        onChanged: { addListener() {} },
      },
      tabs: { sendMessage(tabId, msg) { tabMessages.push({ tabId, msg }); } },
      scripting: {
        getRegisteredContentScripts: async () => [],
        registerContentScripts: async () => {}, unregisterContentScripts: async () => {},
      },
      offscreen: { hasDocument: async () => false },
      downloads: { download() {}, onChanged: { addListener() {} } },
    },
  };
  sandbox.globalThis = sandbox;
  sandbox.self = sandbox;
  host.bind(sandbox);

  vm.createContext(sandbox);
  if (!noNative) vm.runInContext(NATIVE_SRC, sandbox, { filename: 'native.js' });
  if (withBackground) vm.runInContext(BACKGROUND_SRC, sandbox, { filename: 'background.js' });
  return { sandbox, host, fetches, tabMessages, N: sandbox.AIDLP_NATIVE };
}

/** Send a prompt through background.js the way content.js does. */
function forward(sandbox, payload, tabId = 9) {
  return new Promise((resolve) => {
    const keepOpen = sandbox.__onMessage(
      { type: 'AI_DLP_FORWARD', payload: Object.assign({ kind: 'text', tool: 'chatgpt', event: 'submit' }, payload) },
      { tab: { id: tabId } },
      resolve
    );
    if (keepOpen !== true) resolve({ notAsync: true });
  });
}

(async () => {
  // ===== scanText ==========================================================
  {
    const { N, host } = load();
    const policies = [{ id: 'pol-tax-id', status: 'active', action: 'redact', detectors: ['PAN'] }];
    const r = await N.scanText({ text: 'my PAN is ABCPD1234E', tool: 'chatgpt', event: 'submit', policies });
    check('scanText: resolves with the host verdict', r.danger === true && r.removedValues[0] === 'ABCPD1234E',
      JSON.stringify(r));
    const sent = host.seen.text[0] || {};
    check('scanText: sends the prompt, tool, event and policies to the host',
      sent.type === 'scan_text' && sent.text === 'my PAN is ABCPD1234E' && sent.tool === 'chatgpt'
        && sent.event === 'submit' && JSON.stringify(sent.policies) === JSON.stringify(policies),
      JSON.stringify(sent));

    await N.scanText({ text: 'again' });
    check('scanText: one host process serves every prompt', host.seen.connects === 1,
      `connects=${host.seen.connects}`);
    check('scanText: a missing policy list goes as an empty array, not undefined',
      Array.isArray(host.seen.text[1].policies) && host.seen.text[1].policies.length === 0);
  }

  {
    const { N } = load({ reverse: true, textReply: (m) => ({ ...panVerdict(m.id), sanitizedText: m.text }) });
    const [a, b] = await Promise.all([N.scanText({ text: 'first' }), N.scanText({ text: 'second' })]);
    check('scanText: answers are matched to prompts by id, even out of order',
      a.sanitizedText === 'first' && b.sanitizedText === 'second', `${a.sanitizedText}/${b.sanitizedText}`);
  }

  {
    const { N } = load({ textReply: (m) => ({ type: 'error', id: m.id, message: 'unknown type: scan_text' }) });
    let err = null;
    try { await N.scanText({ text: 'x' }); } catch (e) { err = e; }
    check('scanText: a host error is a rejection carrying its reason (an older exe)',
      err && /unknown type: scan_text/.test(err.message), err && err.message);
  }

  {
    const { N } = load({ notRegistered: true });
    let err = null;
    try { await N.scanText({ text: 'x' }); } catch (e) { err = e; }
    check('scanText: an unregistered host is a rejection, not a hang',
      err && /not found/i.test(err.message), err && err.message);
    check('scanText: the error says how to register the host',
      err && /install-windows\.ps1/.test(err.message), err && err.message);
  }

  {
    const { N } = load({ textReply: () => null });
    let err = null;
    const t0 = Date.now();
    try { await N.scanText({ text: 'x' }); } catch (e) { err = e; }
    check('scanText: a silent host times out with a reason',
      err && /did not answer/.test(err.message) && Date.now() - t0 < 2000, err && err.message);
  }

  // A file job that never finishes must not hold a prompt hostage.
  {
    const { N, host } = load({ holdUploads: true });
    const blob = new Blob([Buffer.from('PAN ABCDE1234F')]);
    N.scanBlob(blob, { name: 'big.txt', size: blob.size, mimeType: 'text/plain' }).catch(() => {});
    await wait(50);
    const started = Date.now();
    const r = await Promise.race([
      N.scanText({ text: 'my PAN is ABCPD1234E' }),
      wait(1000).then(() => null),
    ]);
    check('scanText: a prompt is not queued behind a running file job',
      r && r.danger === true && Date.now() - started < 1000, r ? 'answered' : 'still waiting');
    check('scanText: text and files use separate host connections',
      host.seen.connects === 2 && host.seen.fileTypes.includes('upload_end'),
      `connects=${host.seen.connects} file=${host.seen.fileTypes.join(',')}`);
  }

  // ===== background.js routing =============================================
  {
    const { sandbox, fetches, tabMessages } = load({}, { withBackground: true });
    const v = await forward(sandbox, { text: 'my PAN is ABCPD1234E', event: 'input-idle', policies: [] });
    check('routing: a prompt is scanned by the local engine',
      v.ok === true && v.engine === 'native' && v.danger === true, JSON.stringify(v));
    check('routing: the verdict keeps the shape the policy engine reads',
      v.matches.length === 1 && v.matches[0].pattern === 'PAN' && v.matches[0].value === 'ABCPD1234E'
        && v.matches[0].policyId === 'pol-tax-id' && Array.isArray(v.removedValues),
      JSON.stringify(v.matches));
    check('routing: NO network request is made for a prompt', fetches.length === 0,
      JSON.stringify(fetches.map((f) => f.url)));
    check('routing: a typing-time finding still tells the page to redact',
      tabMessages.length === 1 && tabMessages[0].msg.action === 'REDACT_TEXT'
        && tabMessages[0].msg.removedValues[0] === 'ABCPD1234E',
      JSON.stringify(tabMessages));
  }

  {
    const { sandbox, fetches } = load({ notRegistered: true }, { withBackground: true });
    const v = await forward(sandbox, { text: 'my PAN is ABCPD1234E' });
    check('routing: a missing host is a failed scan (failOpen decides), not a clean one',
      v.ok === false && v.kind === 'text' && /not found/i.test(v.error), JSON.stringify(v));
    check('routing: a missing host does NOT fall back to posting the prompt to the server',
      fetches.length === 0, JSON.stringify(fetches.map((f) => f.url)));
  }

  {
    const { sandbox, fetches } = load({}, { withBackground: true, noNative: true });
    const v = await forward(sandbox, { text: 'my PAN is ABCPD1234E' });
    check('routing: if native.js failed to load, the prompt is unscanned, not posted',
      v.ok === false && fetches.length === 0, JSON.stringify({ v, fetches }));
  }

  check('routing: background.js no longer calls /api/text anywhere',
    !/\/api\/text/.test(BACKGROUND_SRC.replace(/\/\/.*$/gm, '')));

  // ===== the policy set the engine receives ================================
  function loadPolicy(serverPolicies) {
    const sb = {
      console: { log() {}, warn() {}, error() {} },
      setTimeout, clearTimeout, Promise, Map, Set, JSON, Math, Date, String, Number,
      Array, Object, Boolean, RegExp, Error,
      chrome: {
        runtime: {
          lastError: null,
          sendMessage(msg, cb) {
            if (msg.type === 'AI_DLP_POLICIES') {
              setTimeout(() => cb(serverPolicies
                ? { ok: true, policies: serverPolicies, version: 1 }
                : { ok: false, error: 'unreachable' }), 0);
            } else if (cb) setTimeout(() => cb({ ok: true }), 0);
          },
        },
        storage: {
          local: { get(keys, cb) { cb && cb({}); }, set(o, cb) { cb && cb(); } },
          onChanged: { addListener() {} },
        },
      },
    };
    sb.globalThis = sb;
    vm.createContext(sb);
    vm.runInContext(POLICY_SRC, sb, { filename: 'policy.js' });
    return sb.AIDLP_POLICY;
  }

  {
    const P = loadPolicy(null);
    await P.refreshPolicies();
    const set = P.enginePolicies();
    const pan = set.find((p) => p.detectors.includes('PAN'));
    const ip = set.find((p) => p.detectors.includes('IPv4'));
    check('policies: with the server down, every built-in category is sent as an active policy',
      set.length === Object.keys(P.CATEGORY_DEFAULTS).length && pan && pan.action === 'redact'
        && pan.status === 'active' && ip && ip.action === 'warn',
      `${set.length} policies`);
  }

  {
    const server = [
      { id: 'pol-tax-id', name: 'Tax identifiers', status: 'inactive', action: 'redact', detectors: ['PAN', 'GSTIN'] },
      { id: 'pol-contact', name: 'Contact', status: 'active', action: 'replace', detectors: ['EMAIL'] },
    ];
    const P = loadPolicy(server);
    await P.refreshPolicies();
    const set = P.enginePolicies();
    const lastTwo = set.slice(-2).map((p) => p.id).join(',');
    check('policies: the server\'s policies are sent, and last so they win',
      lastTwo === 'pol-tax-id,pol-contact', lastTwo);
    check('policies: categories the server covers are not duplicated from the defaults',
      !set.some((p) => p.id === null && (p.detectors.includes('PAN') || p.detectors.includes('EMAIL'))));
    check('policies: categories the server does NOT cover still get their default',
      set.some((p) => p.id === null && p.detectors.includes('Aadhar') && p.action === 'block'));

    // The engine's set must give the same action actionFor() gives, for every
    // category the page knows about — otherwise the two disagree on a finding.
    const engineAction = (cat) => {
      let hit = null;
      for (const p of set) if (p.detectors.includes(cat)) hit = p;   // later wins
      return hit ? (hit.status === 'active' ? hit.action : 'allow') : null;
    };
    const cats = [...new Set([...Object.keys(P.CATEGORY_DEFAULTS), 'PAN', 'GSTIN', 'EMAIL'])];
    const disagree = cats.filter((c) => engineAction(c) !== P.actionFor(c));
    check('policies: the engine and evaluate() agree on every category', disagree.length === 0,
      disagree.join(', '));
  }

  check('policies: content.js attaches the engine policy set to prompt scans',
    /payload\.kind === 'text'[\s\S]{0,300}policies: POLICY\.enginePolicies\(\)/.test(CONTENT_SRC));

  // ===== warn-only findings ==================================================
  // The host keeps a warn-only hit out of `matches` and `danger`: it does not
  // change the prompt. The worker used to drop its `warnings` list, so the page
  // could never tell the user an IP address had been flagged.
  {
    const { sandbox } = load(
      { textReply: (m) => ({
        type: 'scan_text', id: m.id, success: true, engine: 'native', danger: false,
        message: 'Text scanned', matchedPatterns: undefined,
        removedValues: [], replacements: [], matches: [],
        warnings: [{ pattern: 'IPv4', policyId: 'pol-infra', policyName: 'Infrastructure', source: 'regex' }],
        allowedByPolicy: [], sanitizedText: m.text,
      }) },
      { withBackground: true }
    );
    const v = await forward(sandbox, { text: 'server 10.20.30.40 is down', event: 'submit', policies: [] });
    check('warn-only: the forwarded verdict carries the host\'s warnings',
      v.ok === true && v.danger === false && Array.isArray(v.warnings) && v.warnings.length === 1
        && v.warnings[0].pattern === 'IPv4' && v.warnings[0].policyId === 'pol-infra',
      JSON.stringify(v.warnings));
    check('warn-only: no value travels with a warning',
      !JSON.stringify(v.warnings).includes('10.20.30.40'));
  }

  // ===== Extension support for LLM findings ==============================
  // 1. LLM-shaped response
  {
    const { N, sandbox, fetches, tabMessages } = load(
      { textReply: (m) => llmVerdict(m.id) },
      { withBackground: true }
    );
    const r = await N.scanText({ text: 'Send Ravi Kumar file to 14 Marine Drive, PAN ABCDE1234F' });
    check('LLM findings: scanText preserves LLM object and per-match source',
      r.llm && r.llm.status === 'ok' && r.llm.model === 'gemma3:4b' && r.llm.latencyMs === 1420
        && r.matches.some((m) => m.pattern === 'PersonName' && m.source === 'llm')
        && r.matches.some((m) => m.pattern === 'PAN' && m.source === 'regex'),
      JSON.stringify(r.llm));

    const v = await forward(sandbox, {
      text: 'Send Ravi Kumar file to 14 Marine Drive, PAN ABCDE1234F',
      event: 'input-idle',
      policies: []
    });
    check('LLM findings: routing preserves llm object and source on forwarded verdict',
      v.ok === true && v.llm && v.llm.status === 'ok'
        && v.matches.some((m) => m.pattern === 'PersonName' && m.source === 'llm')
        && v.matches.some((m) => m.pattern === 'PAN' && m.source === 'regex'),
      JSON.stringify(v.llm));
    check('LLM findings: typing-time message forwards llm status and source tags to page',
      tabMessages.length === 1 && tabMessages[0].msg.llm && tabMessages[0].msg.llm.status === 'ok'
        && tabMessages[0].msg.matches.some((m) => m.pattern === 'PersonName' && m.source === 'llm'),
      JSON.stringify(tabMessages[0] && tabMessages[0].msg));
    check('LLM findings: LLM prompt scan makes NO network request to DLP server', fetches.length === 0,
      JSON.stringify(fetches.map((f) => f.url)));

    const P = loadPolicy(null);
    const ruling = P.evaluate([v]);
    const person = ruling.replaced.find((x) => x.category === 'PersonName');
    const pan = ruling.redacted.find((x) => x.category === 'PAN');
    check('LLM findings: policy evaluation classifies PersonName (replace) and PAN (redact) with source tags',
      person && person.source === 'llm' && pan && pan.source === 'regex'
        && ruling.substitutions.some((s) => s.value === 'Ravi Kumar' && s.with === '[PERSONNAME_3f9a1c]')
        && ruling.redactValues.includes('ABCDE1234F'),
      `person=${person && person.source} pan=${pan && pan.source}`);
  }

  // 2. Timeout response
  {
    const { sandbox, fetches } = load(
      { textReply: (m) => llmStatusVerdict(m.id, 'timeout', 4000) },
      { withBackground: true }
    );
    const v = await forward(sandbox, { text: 'my PAN is ABCDE1234F' });
    check('LLM findings: LLM timeout response returns regex findings and llm.status: timeout',
      v.ok === true && v.llm && v.llm.status === 'timeout' && v.llm.latencyMs === 4000
        && v.matches.length === 1 && v.matches[0].pattern === 'PAN' && v.matches[0].source === 'regex',
      JSON.stringify(v.llm));
    check('LLM findings: LLM timeout makes NO network request to DLP server', fetches.length === 0);
  }

  // 3. llm.status: down response
  {
    const { sandbox, fetches } = load(
      { textReply: (m) => llmStatusVerdict(m.id, 'down', 30) },
      { withBackground: true }
    );
    const v = await forward(sandbox, { text: 'my PAN is ABCDE1234F' });
    check('LLM findings: LLM down response returns regex findings and llm.status: down',
      v.ok === true && v.llm && v.llm.status === 'down'
        && v.matches.length === 1 && v.matches[0].pattern === 'PAN' && v.matches[0].source === 'regex',
      JSON.stringify(v.llm));
    check('LLM findings: LLM down makes NO network request to DLP server', fetches.length === 0);
  }

  // 4. Default policies for all 7 LLM categories
  {
    const P = loadPolicy(null);
    const replaceTypes = ['PersonName', 'Address', 'DateOfBirth', 'BankAccount', 'MedicalInfo'];
    const warnTypes = ['Organization', 'OtherPII'];
    const replaceOk = replaceTypes.every((t) => P.CATEGORY_DEFAULTS[t] === 'replace' && P.actionFor(t) === 'replace');
    const warnOk = warnTypes.every((t) => P.CATEGORY_DEFAULTS[t] === 'warn' && P.actionFor(t) === 'warn');
    check('LLM findings: all 7 LLM detector categories have correct default actions (5 replace, 2 warn)',
      replaceOk && warnOk,
      `replace=${replaceOk} warn=${warnOk}`);
  }

  // 4b. Default policies for all 7 enterprise DLP LLM categories
  {
    const P = loadPolicy(null);
    const blockTypes = [
      'CredentialsAndSecrets', 'SourceCode', 'FinancialData',
      'CorporateStrategy', 'LegalAndContractual', 'SecurityAndVulnerability'
    ];
    const replaceTypes = ['InternalInfrastructure'];
    const neverOverride = ['CredentialsAndSecrets', 'SecurityAndVulnerability'];
    const justifyOverride = [
      'SourceCode', 'InternalInfrastructure', 'FinancialData',
      'CorporateStrategy', 'LegalAndContractual'
    ];
    const blockOk = blockTypes.every((t) => P.CATEGORY_DEFAULTS[t] === 'block' && P.actionFor(t) === 'block');
    const replaceOk = replaceTypes.every((t) => P.CATEGORY_DEFAULTS[t] === 'replace' && P.actionFor(t) === 'replace');
    const overrideOk = neverOverride.every((t) => P.overrideFor(t) === 'never')
      && justifyOverride.every((t) => P.overrideFor(t) === 'justify');
    check('LLM findings: all 7 enterprise DLP LLM categories have expected default actions and overrides',
      blockOk && replaceOk && overrideOk,
      `block=${blockOk} replace=${replaceOk} override=${overrideOk}`);
  }

  // Opening a chat page starts the host, so its models load before the first
  // prompt; that prompt then uses the same process.
  {
    const { sandbox, host } = load({}, { withBackground: true });
    const warm = () => sandbox.__onMessage({ type: 'AI_DLP_WARM' }, { tab: { id: 9 } }, () => {});
    warm(); warm();
    await wait(20);
    check('warm-up: a chat page starts one host and scans nothing',
      host.seen.connects === 1 && host.seen.text.length === 0, JSON.stringify(host.seen));
    const r = await forward(sandbox, { text: 'my PAN is ABCPD1234E' });
    check('warm-up: the first prompt uses the host already started',
      r.ok === true && host.seen.connects === 1, `connects=${host.seen.connects}`);
  }
  {
    const { sandbox } = load({ notRegistered: true }, { withBackground: true });
    sandbox.__onMessage({ type: 'AI_DLP_WARM' }, { tab: { id: 9 } }, () => {});
    await wait(20);
    const r = await forward(sandbox, { text: 'my PAN is ABCPD1234E' });
    check('warm-up: a missing host is still a failed scan', r.ok === false, JSON.stringify(r));
  }

  // The native scan timeout has to fire before the submit gate gives up, or a
  // wedged host is reported as a bare gate timeout instead of a failed scan.
  {
    const nativeMs = Number((NATIVE_SRC.match(/const TEXT_TIMEOUT_MS = (\d+)/) || [])[1]);
    const gate = CONTENT_SRC.match(/const SUBMIT_GATE_TIMEOUT_MS = (\d+)\s*\*\s*(\d+)/);
    const gateMs = gate ? Number(gate[1]) * Number(gate[2]) : NaN;
    check('timeouts: native text scan gives up before the submit gate does',
      nativeMs > 0 && gateMs > 0 && nativeMs < gateMs, `native=${nativeMs} gate=${gateMs}`);
    // A host that is still loading gets 12s for that plus the 5s scan limit.
    const coldMs = Number((NATIVE_SRC.match(/const TEXT_COLD_TIMEOUT_MS = (\d+)/) || [])[1]);
    const HOST_SRC = fs.readFileSync(path.join(ROOT, '../aidlp-sanitizer/src/detector.rs'), 'utf8');
    const loadMs = 1000 * Number((HOST_SRC.match(/MODEL_LOAD_TIMEOUT: Duration = Duration::from_secs\((\d+)\)/) || [])[1]);
    const nerMs = Number((HOST_SRC.match(/DEFAULT_NER_TIMEOUT_MS: u64 = (\d+)/) || [])[1]);
    check('timeouts: a loading host reports its own failure before the extension gives up',
      loadMs + nerMs < coldMs && coldMs < gateMs, `host=${loadMs}+${nerMs} native=${coldMs} gate=${gateMs}`);
    check('timeouts: native text scan outlasts the host LLM budget (4s) plus regex',
      nativeMs >= 5000, `native=${nativeMs}`);
  }

  // 5. Panel UI source tags and offline note
  {
    const PANEL_SRC = fs.readFileSync(path.join(ROOT, 'panel.js'), 'utf8');
    check('LLM findings: panel.js defines Gemma (local) and Pattern source tags',
      PANEL_SRC.includes('Gemma (local)') && PANEL_SRC.includes('Pattern'));
    check('LLM findings: panel.js displays the quiet note when LLM is offline',
      PANEL_SRC.includes('LLM offline, pattern checks only'));
    check('LLM findings: panel.js exposes LLM status control in its API',
      PANEL_SRC.includes('setLlmStatus') && PANEL_SRC.includes('getLlmStatus'));
  }

  // 6. Dynamic admin-configured Ollama policies propagate through policy.js
  {
    const customPolicies = [
      {
        id: 'pol-custom-codename',
        name: 'Internal Project Codenames',
        category: 'Custom AI Rules',
        status: 'active',
        action: 'replace',
        override: 'justify',
        detectors: ['ProjectCodename'],
        placeholder: 'CODENAME',
        custom: true,
        llmPrompt: 'Confidential project codenames such as Project Orion.',
        llmExamples: [{ text: 'Ship Project Orion soon.', value: 'Project Orion' }],
      },
    ];
    const P = loadPolicy(customPolicies);
    await P.refreshPolicies();
    const ep = P.enginePolicies();
    const forwarded = ep.find((p) => p.id === 'pol-custom-codename');
    check('Admin Ollama policy: enginePolicies forwards placeholder, llmPrompt, and llmExamples',
      !!forwarded && forwarded.placeholder === 'CODENAME'
        && /Project Orion/.test(forwarded.llmPrompt || '')
        && Array.isArray(forwarded.llmExamples) && forwarded.llmExamples.length === 1,
      JSON.stringify(forwarded));
    const ruling = P.evaluate([{
      ok: true,
      kind: 'text',
      danger: true,
      matches: [{
        pattern: 'ProjectCodename',
        value: 'Project Orion',
        action: 'replace',
        replacement: '[CODENAME_123456]',
      }],
    }]);
    check('Admin Ollama policy: custom detector findings evaluate with source llm',
      ruling.replaced.length === 1 && ruling.replaced[0].source === 'llm'
        && ruling.substitutions.some((s) => s.value === 'Project Orion' && s.with === '[CODENAME_123456]'),
      JSON.stringify(ruling));
  }

  console.log(failures ? `\n${failures} check(s) failed` : '\nall checks passed');
  process.exit(failures ? 1 : 0);
})();
