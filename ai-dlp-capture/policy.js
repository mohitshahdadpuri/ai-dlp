/**
 * Policy engine + local store.
 * ---------------------------------------------------------------------------
 * Decides WHAT HAPPENS when the scanner finds something, and records what was
 * done. content.js detects and enforces; it never decides on its own.
 *
 * Loaded before content.js (manifest "js" order); all files in one
 * content_script entry share an isolated-world scope, so a global is the
 * contract.
 *
 * Four actions, per detector category:
 *   allow  — send as-is, record it and nothing else
 *   warn   — send as-is, but tell the user
 *   redact — strip the matched spans out of the prompt
 *   block  — do not send at all; the user has to deal with it
 *
 * NOTE ON HISTORY AND PRIVACY: the history deliberately stores category names
 * and counts ("1 PAN, 2 EMAIL"), never the matched values. A DLP tool that
 * keeps a browser-local log of every credit card number it detected has become
 * the leak it was built to prevent.
 */
(() => {
  'use strict';

  const POLICY_KEY = 'aidlp_policy';
  const HISTORY_KEY = 'aidlp_history';
  const HISTORY_MAX = 200;

  const ACTIONS = ['allow', 'warn', 'redact', 'replace', 'block'];

  // Categories are the server's pattern names. Anything the server reports that
  // is not listed here falls back to `defaultAction`, so a new detector is
  // covered the day it ships rather than being silently ignored.
  const CATEGORY_DEFAULTS = {
    'PAN': 'redact',
    'GSTIN': 'redact',
    'Aadhar': 'block',
    'Passport': 'block',
    'EMAIL': 'redact',
    'Mobile': 'redact',
    'International A/C': 'block',
    'CreditCard': 'block',
    'Amex': 'block',
    'Visa': 'block',
    'Mastercard': 'block',
    'Maestro': 'block',
    'Discover': 'block',
    'JCB': 'block',
    'UnionPay': 'block',
    'InstaPayment': 'block',
    'IMEI': 'redact',
    // Detectors the on-device engine has that the old server did not. Listed
    // so an offline extension governs them the same way the server does.
    'UPI': 'redact',
    'VoterID': 'block',
    'MAC': 'redact',
    'IFSC': 'warn',
    'Vehicle': 'warn',
    'IPv4': 'warn',
    'IPv6': 'warn',

    // LLM-based PII detectors (on-device local LLM: Gemma 3)
    'PersonName': 'replace',
    'Address': 'replace',
    'DateOfBirth': 'replace',
    'BankAccount': 'replace',
    'MedicalInfo': 'replace',
    'Organization': 'warn',
    'OtherPII': 'warn',

    // Extended enterprise DLP detectors (on-device local LLM: Gemma 3)
    'CredentialsAndSecrets': 'block',
    // Pattern detectors for secrets (host patterns.json).
    'ApiKey': 'block',
    'JWT': 'block',
    'PrivateKey': 'block',
    'Password': 'block',
    'SourceCode': 'block',
    'InternalInfrastructure': 'replace',
    'FinancialData': 'block',
    'CorporateStrategy': 'block',
    'LegalAndContractual': 'block',
    'SecurityAndVulnerability': 'block',

    // Off by default: these match ordinary text or benign technical IDs.
    // The SWIFT pattern is `[a-zA-Z]{4}[a-zA-Z]{2}[0-9a-zA-Z]{2}` — ANY
    // eight-letter word, so "declined" is a hit. IIN and Postal match common
    // digit runs. CRYPTO and UUID are marked `optIn: true` in patterns.json so
    // they stay off until an active enforcing policy opts in.
    'SWIFT': 'allow',
    'IIN': 'allow',
    'Postal': 'allow',
    'CRYPTO': 'allow',
    'UUID': 'allow'
  };

  // ---- user override ----------------------------------------------------
  // Whether the USER may keep an original value the policy masked or blocked,
  // per detector. The admin sets the ceiling; the user acts inside it.
  //   never   — the policy is final (cards, government IDs)
  //   justify — the user may keep the original after typing a reason
  //   allow   — the user may keep the original with one click
  // Recorded in history either way (category, count, reason — never the value).
  // A backend policy's `override` field wins; this is the fallback, and a
  // detector in neither falls back to `defaultOverride` — 'never', so an
  // unknown detector cannot be waved through.
  const OVERRIDES = ['never', 'justify', 'allow'];
  const CATEGORY_OVERRIDE_DEFAULTS = {
    'CreditCard': 'never', 'Amex': 'never', 'Visa': 'never', 'Mastercard': 'never',
    'Maestro': 'never', 'Discover': 'never', 'JCB': 'never', 'UnionPay': 'never',
    'InstaPayment': 'never', 'International A/C': 'never',
    'Aadhar': 'never', 'Passport': 'never', 'VoterID': 'never',
    'PAN': 'justify', 'GSTIN': 'justify',
    'EMAIL': 'justify', 'Mobile': 'justify', 'UPI': 'justify',
    'IMEI': 'justify', 'MAC': 'justify',
    'IFSC': 'allow', 'Vehicle': 'allow', 'IPv4': 'allow', 'IPv6': 'allow',
    'PersonName': 'allow', 'Address': 'justify', 'Organization': 'allow',
    'DateOfBirth': 'justify', 'BankAccount': 'justify', 'MedicalInfo': 'justify',
    'OtherPII': 'justify',
    'CredentialsAndSecrets': 'never',
    'ApiKey': 'never', 'JWT': 'never', 'PrivateKey': 'never', 'Password': 'never',
    'SourceCode': 'justify',
    'InternalInfrastructure': 'justify',
    'FinancialData': 'justify',
    'CorporateStrategy': 'justify',
    'LegalAndContractual': 'justify',
    'SecurityAndVulnerability': 'never',
    'SWIFT': 'allow', 'IIN': 'allow', 'Postal': 'allow',
    'CRYPTO': 'justify', 'UUID': 'allow'
  };

  const DEFAULTS = {
    version: 1,
    enabled: true,
    defaultAction: 'redact',
    categories: { ...CATEGORY_DEFAULTS },
    defaultOverride: 'never',
    overrides: { ...CATEGORY_OVERRIDE_DEFAULTS },
    files: {
      onInfected: 'block',
      // A file too large to scan, or a scan that errored. 'allow' keeps the POC
      // usable; 'block' is the correct setting for real enforcement.
      onUnscannable: 'allow',
      // Only the local (native) engine can reach this: it returns a REDACTED
      // COPY of the file, not just a verdict, so there is a third option
      // between allowing a leak and refusing the upload.
      //   sanitize — upload the cleaned copy in place of the original
      //   block    — refuse the upload
      //   warn     — upload the ORIGINAL and say what was in it
      onSensitive: 'sanitize',
      blockedExtensions: ['exe', 'msi', 'bat', 'cmd', 'ps1', 'scr', 'dll', 'vbs']
    },
    // After redacting, send immediately or hand back to the user? Handing back
    // means they see what was removed before it goes — safer, one extra Enter.
    sendAfterRedact: false,
    // Scanner unreachable, or it did not answer in time: let the prompt
    // through, or hold it? Held by default: a DLP check that waves a prompt
    // through whenever it is slow or broken protects nothing on a bad day.
    failOpen: false,
    showPanel: true,
    // AI tools beyond the ones adapters.js ships with.
    //
    // The manifest's content_scripts list is an allowlist, so a tool that is
    // not in it gets NO gate at all - and silently, which is the dangerous
    // direction for a DLP product. This list is how a new tool is covered
    // without shipping an extension release: the worker registers a content
    // script for each host at run time.
    //
    //   [{ host: 'chat.example.ai',
    //      label: 'Example',              // optional, for the popup
    //      composer: ['textarea#foo'],    // optional, when generics miss
    //      sendButton: ['button.send'] }] // optional
    sites: []
  };

  const clone = (o) => JSON.parse(JSON.stringify(o));

  function normalise(stored) {
    const p = Object.assign(clone(DEFAULTS), stored || {});
    p.categories = Object.assign(clone(CATEGORY_DEFAULTS), (stored && stored.categories) || {});
    p.files = Object.assign(clone(DEFAULTS.files), (stored && stored.files) || {});
    p.overrides = Object.assign(clone(CATEGORY_OVERRIDE_DEFAULTS), (stored && stored.overrides) || {});
    if (!OVERRIDES.includes(p.defaultOverride)) p.defaultOverride = DEFAULTS.defaultOverride;
    for (const [k, v] of Object.entries(p.overrides)) {
      if (!OVERRIDES.includes(v)) p.overrides[k] = DEFAULTS.defaultOverride;
    }
    if (!ACTIONS.includes(p.defaultAction)) p.defaultAction = DEFAULTS.defaultAction;
    for (const [k, v] of Object.entries(p.categories)) {
      if (!ACTIONS.includes(v)) p.categories[k] = DEFAULTS.defaultAction;
    }
    p.sites = normaliseSites(stored && stored.sites);
    return p;
  }

  /**
   * Clean the server's site list into something safe to register.
   *
   * Every entry here turns into a content script on a real origin, so a typo
   * that slips through becomes either a page we fail to cover or a page we
   * inject into by mistake. Anything that is not a plain hostname is dropped
   * rather than guessed at.
   */
  function normaliseSites(raw) {
    if (!Array.isArray(raw)) return [];
    const out = [];
    const seen = new Set();

    for (const entry of raw) {
      const src = typeof entry === 'string' ? { host: entry } : (entry || {});
      let host = String(src.host || '').trim().toLowerCase();

      // Accept a pasted URL or origin, keep only the hostname.
      host = host.replace(/^[a-z]+:\/\//, '').split('/')[0].split(':')[0];

      // A bare hostname, nothing wildcarded. '*' would be a request to inject
      // everywhere, which is a different decision from adding a tool and is
      // not one the site list gets to make.
      if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/.test(host)) continue;
      if (seen.has(host)) continue;
      seen.add(host);

      const site = { host };
      if (src.label) site.label = String(src.label).slice(0, 60);
      const sel = (v) => (Array.isArray(v) ? v.filter((x) => typeof x === 'string' && x.trim()) : []);
      if (sel(src.composer).length) site.composer = sel(src.composer);
      if (sel(src.sendButton).length) site.sendButton = sel(src.sendButton);
      out.push(site);
    }
    return out;
  }

  // In-memory copy so enforcement never waits on storage. Kept in step by the
  // storage listener below.
  let current = normalise(null);
  const listeners = new Set();

  function load() {
    return new Promise((resolve) => {
      try {
        chrome.storage.local.get([POLICY_KEY], (res) => {
          if (!chrome.runtime.lastError) current = normalise(res && res[POLICY_KEY]);
          resolve(current);
        });
      } catch (_) {
        resolve(current);       // extension context gone; defaults still apply
      }
    });
  }

  function save(next) {
    current = normalise(next);
    return new Promise((resolve) => {
      try {
        chrome.storage.local.set({ [POLICY_KEY]: current }, () => resolve(current));
      } catch (_) {
        resolve(current);
      }
    });
  }

  const POLICY_SYNC_KEY = 'aidlp_policy_sync';
  const POLICY_POLL_MS = 15000;
  let refreshInFlight = null;
  let autoRefreshStarted = false;

  try {
    chrome.storage.onChanged.addListener((changes, area) => {
      if (area !== 'local') return;
      if (changes[POLICY_KEY]) {
        current = normalise(changes[POLICY_KEY].newValue);
        listeners.forEach((fn) => { try { fn(current); } catch (_) {} });
      }
      if (changes[POLICY_SYNC_KEY]) {
        const sync = changes[POLICY_SYNC_KEY].newValue;
        if (!sync || !sync.version || sync.version !== remote.version) {
          refreshPolicies({ silent: true });
        }
      }
    });
  } catch (_) { /* no storage access */ }

  // ---- backend policies --------------------------------------------------
  // Phase 1: the backend is authoritative and the console shows these
  // read-only. The local DEFAULTS above stay as a fallback so that a
  // policy-API outage degrades to "still enforcing something" rather than
  // "enforcing nothing".
  const remote = {
    status: 'idle',      // idle | loading | ok | empty | error
    list: [],
    byCategory: new Map(),   // detector name -> policy
    version: null,
    generatedAt: null,
    error: null,
    fetchedAt: null
  };

  function indexPolicies(list) {
    remote.byCategory = new Map();
    LLM_DETECTORS.clear();
    for (const d of BUILTIN_LLM_DETECTORS) LLM_DETECTORS.add(d);
    for (const pol of list) {
      const isLlm = Boolean(pol.llmPrompt || pol.custom);
      for (const d of pol.detectors || []) {
        remote.byCategory.set(d, pol);
        if (isLlm) LLM_DETECTORS.add(d);
      }
    }
  }

  function startAutoRefresh() {
    if (autoRefreshStarted) return;
    autoRefreshStarted = true;
    try {
      if (typeof document !== 'undefined' && typeof document.addEventListener === 'function') {
        document.addEventListener('visibilitychange', () => {
          if (document.visibilityState === 'visible') refreshPolicies({ silent: true });
        });
      }
      if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
        window.addEventListener('focus', () => refreshPolicies({ silent: true }));
      }
      if (typeof setInterval === 'function') {
        const timer = setInterval(() => {
          if (typeof document !== 'undefined' && document.visibilityState === 'hidden') return;
          refreshPolicies({ silent: true });
        }, POLICY_POLL_MS);
        if (timer && typeof timer.unref === 'function') timer.unref();
      }
    } catch (_) {}
  }

  function refreshPolicies(opts) {
    startAutoRefresh();
    if (refreshInFlight) return refreshInFlight;

    const silent = !!(opts && opts.silent);
    const hadPolicies = remote.status === 'ok' || remote.status === 'empty';
    const prevSnapshot = hadPolicies ? JSON.stringify({ v: remote.version, l: remote.list }) : null;

    if (!silent || !hadPolicies) {
      remote.status = 'loading';
      remote.error = null;
      notify();
    }

    refreshInFlight = new Promise((resolve) => {
      let settled = false;
      const done = (r, shouldNotify = true) => {
        if (!settled) {
          settled = true;
          refreshInFlight = null;
          if (shouldNotify) notify();
          resolve(r);
        }
      };

      // A dropped reply (worker asleep, extension reloaded) would otherwise
      // leave the console spinning forever.
      const timer = setTimeout(() => {
        if (!silent || !hadPolicies) {
          remote.status = 'error';
          remote.error = 'no response from the extension background';
        }
        done(remote, !silent || !hadPolicies);
      }, 12000);

      try {
        chrome.runtime.sendMessage({ type: 'AI_DLP_POLICIES' }, (res) => {
          clearTimeout(timer);
          const err = chrome.runtime.lastError;

          if (err || !res || !res.ok) {
            if (!silent || !hadPolicies) {
              remote.status = 'error';
              remote.error = (err && err.message) || (res && res.error) || 'unreachable';
              done(remote, true);
            } else {
              done(remote, false);
            }
          } else {
            remote.list = res.policies || [];
            remote.version = res.version;
            remote.generatedAt = res.generatedAt;
            remote.fetchedAt = Date.now();
            remote.status = remote.list.length ? 'ok' : 'empty';
            remote.error = null;
            indexPolicies(remote.list);
            const nextSnapshot = JSON.stringify({ v: remote.version, l: remote.list });
            const changed = prevSnapshot !== nextSnapshot;
            done(remote, !silent || changed);
          }
        });
      } catch (error) {
        clearTimeout(timer);
        if (!silent || !hadPolicies) {
          remote.status = 'error';
          remote.error = String(error);
          done(remote, true);
        } else {
          done(remote, false);
        }
      }
    });

    return refreshInFlight;
  }

  // The policy governing a detector, if the backend gave us one.
  function policyFor(category) {
    return remote.byCategory.get(category) || null;
  }

  /**
   * The policy set the on-device engine should apply to a prompt.
   *
   * Prompt text is scanned by the local Rust host, which applies policy the
   * way the server's /api/text did: it needs `id, name, status, action,
   * detectors`. This is built to give EXACTLY the answers actionFor() gives,
   * so the engine and evaluate() cannot disagree about a finding:
   *
   *   - the backend's policies, when we have them;
   *   - for every built-in category the backend does not cover, a synthetic
   *     active policy carrying the local default. That is also the whole set
   *     when the policy API is unreachable, which is how a server outage
   *     still enforces something rather than nothing.
   *
   * Backend policies come LAST because the engine lets a later policy win for
   * a detector named twice. Contains names and actions only — nothing here is
   * sensitive, and none of it is the prompt.
   */
  function enginePolicies() {
    const covered = new Set();
    for (const pol of remote.list) {
      for (const d of pol.detectors || []) covered.add(String(d));
    }

    const out = [];
    for (const [category, action] of Object.entries(current.categories)) {
      if (covered.has(category)) continue;
      out.push({ id: null, name: null, status: 'active', action, detectors: [category] });
    }
    for (const pol of remote.list) {
      const item = {
        id: pol.id || null,
        name: pol.name || null,
        status: pol.status,
        action: pol.action,
        detectors: (pol.detectors || []).map(String)
      };
      if (pol.custom) item.custom = true;
      if (pol.placeholder) item.placeholder = String(pol.placeholder);
      if (pol.llmPrompt) item.llmPrompt = String(pol.llmPrompt);
      if (Array.isArray(pol.llmExamples) && pol.llmExamples.length) item.llmExamples = pol.llmExamples;
      out.push(item);
    }
    return out;
  }

  // ---- role --------------------------------------------------------------
  // Set from the toolbar popup. This gates what the console OFFERS, not what
  // the server ACCEPTS — it lives in extension storage where any user can edit
  // it, so treat it as a UI preference. Real authority is the server's
  // AIDLP_ADMIN_TOKEN check. Defaults to 'employee' so an unconfigured install
  // is read-only rather than accidentally administrative.
  const ROLE_KEY = 'aidlp_role';
  const ROLES = ['employee', 'admin'];
  let role = 'employee';

  function loadRole() {
    return new Promise((resolve) => {
      try {
        chrome.storage.local.get([ROLE_KEY], (res) => {
          if (!chrome.runtime.lastError && res && ROLES.includes(res[ROLE_KEY])) {
            role = res[ROLE_KEY];
          }
          resolve(role);
        });
      } catch (_) { resolve(role); }
    });
  }

  function setRole(next) {
    if (!ROLES.includes(next)) return Promise.resolve(role);
    role = next;
    return new Promise((resolve) => {
      try {
        chrome.storage.local.set({ [ROLE_KEY]: role }, () => { notify(); resolve(role); });
      } catch (_) { notify(); resolve(role); }
    });
  }

  // Picked up without a reload when the popup changes it in another context.
  try {
    chrome.storage.onChanged.addListener((changes, area) => {
      if (area !== 'local' || !changes[ROLE_KEY]) return;
      const next = changes[ROLE_KEY].newValue;
      if (ROLES.includes(next) && next !== role) { role = next; notify(); }
    });
  } catch (_) {}

  loadRole();

  // ---- policy writes (admin) ---------------------------------------------
  // Applied optimistically so the switch responds at once, then reconciled with
  // whatever the server actually stored. On failure the local value is rolled
  // back — a toggle that looks like it worked but didn't is worse than one that
  // visibly refuses.
  function setPolicy(id, patch) {
    const pol = remote.list.find((p) => p.id === id);
    if (!pol) return Promise.resolve({ ok: false, error: 'unknown policy' });

    const editable = ['status', 'action', 'override', 'name', 'description', 'category', 'detectors', 'placeholder', 'llmPrompt', 'llmExamples'];
    const fields = editable.filter((k) => patch[k] !== undefined);
    if (!fields.length) return Promise.resolve({ ok: false, error: 'nothing to change' });

    // Snapshot only the fields being written, so a rollback cannot clobber a
    // field this call never touched.
    const previous = {};
    for (const k of fields) previous[k] = pol[k];
    if (fields.every((k) => pol[k] === patch[k])) return Promise.resolve({ ok: true, policy: pol });

    for (const k of fields) pol[k] = patch[k];
    indexPolicies(remote.list);      // enforcement reads this immediately
    notify();

    return new Promise((resolve) => {
      let settled = false;
      const done = (r) => {
        if (settled) return;
        settled = true;
        if (!r.ok) { Object.assign(pol, previous); indexPolicies(remote.list); }
        notify();
        resolve(r);
      };

      const timer = setTimeout(() => done({ ok: false, error: 'no response from the extension background' }), 12000);

      try {
        chrome.runtime.sendMessage({ type: 'AI_DLP_POLICY_UPDATE', id, patch }, (res) => {
          clearTimeout(timer);
          const err = chrome.runtime.lastError;
          if (err || !res || !res.ok) {
            return done({ ok: false, error: (err && err.message) || (res && res.error) || 'unreachable' });
          }
          // Trust the server's copy over the optimistic one.
          if (res.policy) Object.assign(pol, res.policy);
          if (res.version !== undefined) remote.version = res.version;
          indexPolicies(remote.list);
          done({ ok: true, policy: pol });
        });
      } catch (error) {
        clearTimeout(timer);
        done({ ok: false, error: String(error) });
      }
    });
  }

  function notify() {
    listeners.forEach((fn) => { try { fn(current); } catch (_) {} });
  }

  // The first active policy that would block, redact or replace an LLM
  // finding — built-in AI detectors or an admin's custom AI rule. Null when
  // every AI policy is off, allow-only or warn-only: then a dead model costs
  // nothing and the prompt is not held back.
  function enforcingLlmPolicy() {
    for (const pol of remote.list || []) {
      if (!pol || pol.status !== 'active') continue;
      if (!['block', 'redact', 'replace'].includes(pol.action)) continue;
      if (pol.llmPrompt || (pol.detectors || []).some((d) => LLM_DETECTORS.has(String(d)))) return pol;
    }
    // Server policies not loaded yet: fall back to the local category settings.
    if ((remote.list || []).length) return null;
    for (const [category, action] of Object.entries((current && current.categories) || {})) {
      if (LLM_DETECTORS.has(category) && ['block', 'redact', 'replace'].includes(action)) return { id: null, name: null };
    }
    return null;
  }

  // Detector names the local LLM reports (the native host's LLM_DETECTORS + custom admin LLM rules).
  // Used to label a finding whose verdict predates the per-match `source`.
  const BUILTIN_LLM_DETECTORS = [
    'PersonName', 'Address', 'Organization', 'DateOfBirth',
    'BankAccount', 'MedicalInfo', 'OtherPII',
    'CredentialsAndSecrets', 'SourceCode', 'InternalInfrastructure',
    'FinancialData', 'CorporateStrategy', 'LegalAndContractual',
    'SecurityAndVulnerability'
  ];
  const LLM_DETECTORS = new Set(BUILTIN_LLM_DETECTORS);

  function sendBg(msg) {
    return new Promise((resolve) => {
      const timer = setTimeout(() => resolve({ ok: false, error: 'no response from the extension background' }), 12000);
      try {
        chrome.runtime.sendMessage(msg, (res) => {
          clearTimeout(timer);
          const err = chrome.runtime.lastError;
          if (err || !res) {
            return resolve({ ok: false, error: (err && err.message) || 'no response' });
          }
          resolve(res);
        });
      } catch (error) {
        clearTimeout(timer);
        resolve({ ok: false, error: String(error) });
      }
    });
  }

  async function adminLogin(creds) {
    const res = await sendBg({ type: 'AI_DLP_ADMIN_LOGIN', creds });
    if (res && res.ok) { role = 'admin'; notify(); }
    return res;
  }

  async function adminLogout() {
    const res = await sendBg({ type: 'AI_DLP_ADMIN_LOGOUT' });
    role = 'employee';
    notify();
    return res;
  }

  function adminStatus() {
    return sendBg({ type: 'AI_DLP_ADMIN_STATUS' });
  }

  async function createPolicy(policyDef) {
    const res = await sendBg({ type: 'AI_DLP_POLICY_CREATE', policy: policyDef });
    if (res && res.ok && res.policy) {
      const idx = remote.list.findIndex((p) => p.id === res.policy.id);
      if (idx >= 0) remote.list[idx] = res.policy;
      else remote.list.push(res.policy);
      if (res.version !== undefined) remote.version = res.version;
      remote.status = 'ok';
      indexPolicies(remote.list);
      notify();
    }
    return res;
  }

  async function uploadPolicies(payload) {
    const res = await sendBg({ type: 'AI_DLP_POLICY_UPLOAD', payload });
    if (res && res.ok && Array.isArray(res.policies)) {
      remote.list = res.policies;
      if (res.version !== undefined) remote.version = res.version;
      remote.status = remote.list.length ? 'ok' : 'empty';
      indexPolicies(remote.list);
      notify();
    }
    return res;
  }

  async function deletePolicy(id) {
    const res = await sendBg({ type: 'AI_DLP_POLICY_DELETE', id });
    if (res && res.ok) {
      remote.list = remote.list.filter((p) => p.id !== id);
      if (res.version !== undefined) remote.version = res.version;
      remote.status = remote.list.length ? 'ok' : 'empty';
      indexPolicies(remote.list);
      notify();
    }
    return res;
  }

  function actionFor(category) {
    // Backend first. An inactive policy is deliberately not enforced.
    const pol = policyFor(category);
    if (pol) return pol.status === 'active' ? pol.action : 'allow';

    // No backend policy for this detector: fall back to the built-in defaults.
    return current.categories[category] || current.defaultAction;
  }

  // May the user keep the original for this detector? Backend first, like
  // actionFor; an older server with no `override` field falls through to the
  // local default rather than to 'allow'.
  function overrideFor(category) {
    const pol = policyFor(category);
    if (pol && OVERRIDES.includes(pol.override)) return pol.override;
    return current.overrides[category] || current.defaultOverride;
  }

  /**
   * Decide what to do with a set of scan verdicts.
   *
   * `opts.approved` — Map(value -> { reason }) of originals the user chose to
   * keep. A value is exempt only where overrideFor() its category permits it,
   * so an approval can never get a value past a 'never' policy, and one value
   * matched by two detectors stays masked if either of them is final.
   *
   * Returns:
   *   send         — may the prompt go?
   *   redactValues — spans to strip out
   *   blocked/warned/redacted — [{category, count}] for the UI and history
   *   overridden   — [{category, count, action, overridden, reasons}] the user kept
   *   reviewable   — [{value, with, category, action, override, policyId, policyName}]
   *                  per value acted on, for the review card (values never
   *                  reach history)
   *   unscanned    — a scan failed; `send` already reflects failOpen
   */
  function evaluate(verdicts, opts) {
    const approved = (opts && opts.approved) || new Map();
    const result = {
      send: true, redactValues: [], substitutions: [],
      blocked: [], warned: [], redacted: [], replaced: [],
      overridden: [], reviewable: [],
      unscanned: false, fileBlocked: [], llmUnavailable: false
    };

    if (!current.enabled) return result;      // protection switched off

    // Whether the on-device LLM was asked and did not answer (timed out, or
    // the Ollama endpoint is unreachable) for any text scan in this batch.
    let llmFailed = false;

    const byCategory = new Map();             // category -> Set(values)
    // Warn-only findings. The local host never counts them as "danger" — they
    // do not change the prompt — and lists them apart, in `warnings`, with the
    // category and policy but no value. Without reading that list a warning
    // policy (an IP address) told the user nothing at all.
    const warnedOnly = new Map();             // category -> history entry

    for (const v of verdicts) {
      if (!v) { result.unscanned = true; continue; }

      if (v.ok === false) { result.unscanned = true; continue; }

      if (v.kind === 'file') {
        // The upload gate owns file enforcement and marks a verdict `resolved`
        // once it has acted on it. Deciding again here would block a submit
        // over a file whose cleaned copy is already sitting in the composer.
        if (v.resolved || !v.danger) continue;

        // 'Sensitive file' is the local engine's finding, 'Infected file' the
        // server's. They are different problems with different settings, and
        // filing one under the other names the wrong policy in the history.
        const category = v.category === 'Sensitive file' ? 'Sensitive file' : 'Infected file';
        const setting = category === 'Sensitive file'
          ? current.files.onSensitive
          : current.files.onInfected;

        // Only 'block' stops a submit. A file the gate never resolved cannot
        // be sanitized from here — the cleaned bytes are already gone.
        if (setting !== 'block') continue;

        const pol = policyFor(category);
        result.fileBlocked.push({
          category, count: 1, name: v.name, action: 'block',
          policyId: pol ? pol.id : null, policyName: pol ? pol.name : null
        });
        result.send = false;
        continue;
      }

      if (v.llm && (v.llm.status === 'timeout' || v.llm.status === 'down')) llmFailed = true;
      // An older host reports a missing local model as 'disabled' and lists
      // it here. The model was meant to run, so that is a failed check too.
      if (v.llm && Array.isArray(v.llm.missingModels) && v.llm.missingModels.length) llmFailed = true;

      for (const w of Array.isArray(v.warnings) ? v.warnings : []) {
        if (!w || !w.pattern) continue;
        const prev = warnedOnly.get(w.pattern);
        if (prev) { prev.count++; continue; }
        warnedOnly.set(w.pattern, {
          category: w.pattern, count: 1, action: 'warn',
          policyId: w.policyId || null, policyName: w.policyName || null,
          source: w.source || (LLM_DETECTORS.has(w.pattern) ? 'llm' : 'regex')
        });
      }

      if (!v.danger) continue;

      // Prefer per-match detail so each category can act differently; fall back
      // to the flat list when the server did not send `matches`.
      if (Array.isArray(v.matches) && v.matches.length) {
        for (const m of v.matches) {
          if (!byCategory.has(m.pattern)) byCategory.set(m.pattern, new Map());
          // value -> { replacement, source }
          // The token is the SERVER's/host's, not ours: it is derived from a salted hash
          // the extension does not hold, and re-deriving it here would produce
          // a different placeholder for the same value.
          byCategory.get(m.pattern).set(m.value, { replacement: m.replacement, source: m.source });
        }
      } else {
        const cats = v.matchedPatterns && v.matchedPatterns.length ? v.matchedPatterns : ['Sensitive data'];
        for (const c of cats) {
          if (!byCategory.has(c)) byCategory.set(c, new Map());
          for (const val of v.removedValues || []) byCategory.get(c).set(val, undefined);
        }
        for (const r of v.replacements || []) {
          const c = cats[0] || 'Sensitive data';
          byCategory.get(c).set(r.value, r.with);
        }
      }
    }

    // Fail closed when the AI check could not run. Regex alone cannot see
    // names, addresses or custom AI rules, so a prompt that only "passed"
    // because the model never answered would go out unprotected. Blocked —
    // not warned — whenever an active AI policy would have acted on a find.
    if (llmFailed) {
      const pol = enforcingLlmPolicy();
      if (pol) {
        result.llmUnavailable = true;
        result.blocked.push({
          category: 'AI check unavailable', count: 1, action: 'block',
          policyId: pol.id || null, policyName: pol.name || null, source: 'llm'
        });
        result.send = false;
      }
    }

    // A value some FINAL policy enforces cannot be kept, whatever another
    // detector that matched the same text allows.
    const finalValues = new Set();
    if (approved.size) {
      for (const [category, vals] of byCategory) {
        if (overrideFor(category) === 'never' && ['block', 'redact', 'replace'].includes(actionFor(category))) {
          for (const v of vals.keys()) finalValues.add(v);
        }
      }
    }

    for (const [category, allValues] of byCategory) {
      const action = actionFor(category);
      const pol = policyFor(category);
      const override = overrideFor(category);

      // Pull out what the user already chose to keep. Only enforcing actions
      // can be overridden — warn and allow send the value anyway.
      let values = allValues;
      if (approved.size && override !== 'never' && ['block', 'redact', 'replace'].includes(action)) {
        values = new Map();
        const kept = [];
        for (const [val, data] of allValues) {
          if (approved.has(val) && !finalValues.has(val)) kept.push(val);
          else values.set(val, data);
        }
        if (kept.length) {
          result.overridden.push({
            category, count: kept.length, action, overridden: true, override,
            policyId: pol ? pol.id : null, policyName: pol ? pol.name : null,
            reasons: kept.map((v) => approved.get(v).reason).filter(Boolean)
          });
        }
        if (!values.size) continue;
      }

      let catSource = null;
      for (const item of values.values()) {
        const s = typeof item === 'object' && item !== null ? item.source : null;
        if (s) { catSource = s; break; }
      }
      const entry = {
        category, count: values.size, action,
        policyId: pol ? pol.id : null,
        policyName: pol ? pol.name : null,
        source: catSource || (LLM_DETECTORS.has(category) ? 'llm' : 'regex')
      };

      if (['block', 'redact', 'replace'].includes(action)) {
        for (const [val, data] of values) {
          const token = typeof data === 'object' && data !== null ? data.replacement : data;
          result.reviewable.push({
            value: val, with: action === 'replace' && token ? token : '',
            category, action, override,
            policyId: entry.policyId, policyName: entry.policyName
          });
        }
      }

      if (action === 'block') {
        result.blocked.push(entry);
        result.send = false;
      } else if (action === 'replace') {
        result.replaced.push(entry);
        for (const [val, data] of values) {
          const token = typeof data === 'object' && data !== null ? data.replacement : data;
          if (result.substitutions.some((s) => s.value === val)) continue;
          // No token means the server did not treat this as a replacement —
          // an older build, or the two disagree about the policy. Deleting is
          // the safe reading of "get rid of it"; inventing a placeholder here
          // would not match what the server logged.
          if (token === undefined || token === null) {
            if (!result.redactValues.includes(val)) result.redactValues.push(val);
          } else {
            result.substitutions.push({ value: val, with: token });
          }
        }
        if (!current.sendAfterRedact) result.send = false;
      } else if (action === 'redact') {
        result.redacted.push(entry);
        for (const val of values.keys()) if (!result.redactValues.includes(val)) result.redactValues.push(val);
        if (!current.sendAfterRedact) result.send = false;
      } else if (action === 'warn') {
        result.warned.push(entry);
      }
      // 'allow' — recorded by the caller, nothing to do
    }

    // The engine already applied policy to these: it only warned. Reported as
    // warnings unless the same category is already counted from `matches`
    // (a server that sends warn hits there too).
    for (const [category, entry] of warnedOnly) {
      if (!result.warned.some((w) => w.category === category)) result.warned.push(entry);
    }

    if (result.unscanned && !current.failOpen) result.send = false;

    return result;
  }

  // Files get a decision before the bytes ever reach the page.
  // The detector name the backend uses for this check. It is a detector of the
  // file policy (pol-malware by default), so the same toggle governs the
  // client-side name check and the server's scan.
  const FILE_TYPE_DETECTOR = 'Blocked file type';

  function evaluateFileName(name) {
    // Match the server's normalisation: Windows ignores trailing dots and
    // spaces when resolving a name, so "payload.exe " runs as payload.exe.
    const cleaned = String(name || '').replace(/[\s.]+$/, '');
    const ext = cleaned.includes('.') ? cleaned.split('.').pop().toLowerCase() : '';
    if (!ext || !current.files.blockedExtensions.includes(ext)) return 'allow';

    // The local list says the name looks executable. Whether that BLOCKS is the
    // backend policy's decision — otherwise disabling the policy stops the
    // server rejecting the file while the client still refuses to send it, and
    // the toggle appears to do nothing.
    const pol = policyFor(FILE_TYPE_DETECTOR);

    // No policy for it (the set never loaded, or the backend does not define
    // one): keep the local list authoritative. Deliberately NOT actionFor(),
    // whose fallback is defaultAction — 'redact' — which reads as "do not
    // block" and would fail open exactly when the backend is unreachable.
    if (!pol) return 'block';

    return pol.status === 'active' && pol.action === 'block' ? 'block' : 'allow';
  }

  // Who decided, so history can attribute the block instead of logging a null
  // policy against it.
  function fileTypePolicy() {
    return policyFor(FILE_TYPE_DETECTOR);
  }

  // ---- history ----------------------------------------------------------
  // An action is one of four types, which is what the console shows:
  //   scan      nothing found
  //   detection found, but policy allowed or only warned
  //   redaction spans stripped out
  //   block     not sent at all
  // Every action gets its own type and a status that says what was actually
  // done. 'replace' previously fell through to "Allowed", which read as though
  // nothing had happened to a prompt that had in fact been rewritten.
  function classify(entry) {
    if (entry.action === 'block') return { type: 'block', status: 'Blocked' };
    if (entry.action === 'redact') {
      return { type: 'redaction', status: entry.sent ? 'Redacted and sent' : 'Redacted, not sent' };
    }
    if (entry.action === 'replace') {
      return { type: 'replacement', status: entry.sent ? 'Replaced and sent' : 'Replaced, not sent' };
    }
    if (entry.action === 'override') {
      return { type: 'override', status: entry.sent ? 'Sent with user override' : 'Override, not sent' };
    }
    if (entry.action === 'warn') return { type: 'detection', status: 'Flagged, sent' };
    if (entry.action === 'allow' && entry.items && entry.items.length) {
      return { type: 'detection', status: 'Allowed by policy' };
    }
    if (entry.items && entry.items.length) return { type: 'detection', status: 'Allowed' };
    return { type: 'scan', status: 'Clean' };
  }

  const newClientId = () => `c-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;

  function addHistory(entry) {
    const { type, status } = classify(entry);

    // The governing policy, where one applies. Several findings can share an
    // action, so name the policy behind the first one that has one.
    const withPolicy = (entry.items || []).find((i) => i.policyId);

    const record = Object.assign({
      clientId: newClientId(),
      at: Date.now(),
      type,
      status,
      policyId: withPolicy ? withPolicy.policyId : null,
      policyName: withPolicy ? withPolicy.policyName : null,
      source: 'session'
    }, entry);

    // Best-effort backend copy. Never awaited: the console already has it, so a
    // slow or dead API must not hold up the UI.
    try {
      chrome.runtime.sendMessage({ type: 'AI_DLP_HISTORY_ADD', entry: record });
    } catch (_) { /* context gone */ }

    return new Promise((resolve) => {
      try {
        chrome.storage.local.get([HISTORY_KEY], (res) => {
          const list = (res && res[HISTORY_KEY]) || [];
          list.unshift(record);
          if (list.length > HISTORY_MAX) list.length = HISTORY_MAX;
          chrome.storage.local.set({ [HISTORY_KEY]: list }, () => resolve(list));
        });
      } catch (_) {
        resolve([]);
      }
    });
  }

  function getHistory() {
    return new Promise((resolve) => {
      try {
        chrome.storage.local.get([HISTORY_KEY], (res) => resolve((res && res[HISTORY_KEY]) || []));
      } catch (_) {
        resolve([]);
      }
    });
  }

  // Session entries plus whatever the backend has, newest first.
  //
  // Returns { entries, remoteStatus, error } — never rejects. The console must
  // be able to render "history unavailable" as a state, and a failed backend
  // must still show the session's own actions rather than nothing at all.
  function loadHistory() {
    return getHistory().then((session) => new Promise((resolve) => {
      const finish = (remoteStatus, remote, error) => {
        const seen = new Set(session.map((e) => e.clientId).filter(Boolean));
        const extra = (remote || [])
          .filter((e) => !e.clientId || !seen.has(e.clientId))
          .map((e) => Object.assign({ source: 'backend' }, e));

        resolve({
          entries: session.concat(extra).sort((a, b) => (b.at || 0) - (a.at || 0)),
          sessionCount: session.length,
          remoteStatus,
          error: error || null
        });
      };

      let settled = false;
      const timer = setTimeout(() => {
        if (!settled) { settled = true; finish('error', [], 'no response from the extension background'); }
      }, 12000);

      try {
        chrome.runtime.sendMessage({ type: 'AI_DLP_HISTORY_GET', limit: 100 }, (res) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          const err = chrome.runtime.lastError;
          if (err || !res || !res.ok) {
            finish('error', [], (err && err.message) || (res && res.error) || 'unreachable');
          } else {
            finish(res.remoteStatus === 'admin-only' ? 'admin-only' : 'ok', res.entries || []);
          }
        });
      } catch (error) {
        clearTimeout(timer);
        if (!settled) { settled = true; finish('error', [], String(error)); }
      }
    }));
  }

  function clearHistory() {
    try { chrome.runtime.sendMessage({ type: 'AI_DLP_HISTORY_CLEAR' }); } catch (_) {}
    return new Promise((resolve) => {
      try {
        chrome.storage.local.set({ [HISTORY_KEY]: [] }, () => resolve([]));
      } catch (_) {
        resolve([]);
      }
    });
  }

  globalThis.AIDLP_POLICY = {
    ACTIONS,
    DEFAULTS,
    CATEGORY_DEFAULTS,
    HISTORY_KEY,
    get: () => current,
    load,
    save,
    onChange: (fn) => { listeners.add(fn); return () => listeners.delete(fn); },
    actionFor,
    overrideFor,
    OVERRIDES,
    policyFor,
    enginePolicies,
    policies: () => remote,
    refreshPolicies,
    setPolicy,
    // Kept as a thin wrapper: it reads better at the call site and is what the
    // toggle actually means.
    setPolicyStatus: (id, status) => setPolicy(id, { status }),
    setPolicyAction: (id, action) => setPolicy(id, { action }),
    setPolicyOverride: (id, override) => setPolicy(id, { override }),
    createPolicy,
    uploadPolicies,
    deletePolicy,
    adminLogin,
    adminLogout,
    adminStatus,
    ROLES,
    ROLE_KEY,
    role: () => role,
    isAdmin: () => role === 'admin',
    setRole,
    loadRole,
    evaluate,
    evaluateFileName,
    fileTypePolicy,
    addHistory,
    getHistory,
    loadHistory,
    clearHistory,
  };
})();
