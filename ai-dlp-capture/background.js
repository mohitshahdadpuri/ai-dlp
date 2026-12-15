/**
 * Background service worker — the only code that leaves the page.
 *
 * Together with forwardToPiiService() in content.js this is the single
 * integration point: swapping the stub for the real PII service means editing
 * API_BASE_URL and these two senders, and nothing in the capture path.
 *
 * The content script BLOCKS the user's submit/upload waiting on these
 * verdicts, so every path must answer. A dropped reply would hold the composer
 * hostage until the gate times out.
 */

// Where the PII/AV service lives.
//
// This is the DEFAULT only — the real value is set from the toolbar popup and
// stored in chrome.storage.local, so the same build can be pointed at a
// different host without an edit-and-reload. This constant is what a fresh
// install uses until someone changes it.
//
// Whatever origin ends up in use MUST be covered by manifest.json's
// host_permissions, or every fetch fails — and it fails silently, because a
// blocked request looks the same as a scan error. The manifest grants
// <all_urls> precisely so a user-supplied host works; narrow that and you must
// keep the two in step. test/capture-test.js asserts the default is covered.
//
// http:// is fine from the service worker (host permissions cover it; the
// mixed-content rule that would block this only applies to content scripts).
// Prompt text does NOT use this connection — it is scanned by the local host.
// What does: policies, history (categories and counts, never values) and, only
// when the file engine is set to 'api', uploaded file bytes. Those bytes travel
// in clear over http, so keep it to a trusted network and use https for
// anything real.
const DEFAULT_API_BASE_URL = 'https://aidlp-console.vercel.app';
const API_BASE_KEY = 'aidlp_api_base';
// Audit key the DLP admin hands out. The server only records history events
// that carry it (or an admin token); it cannot read or clear the log.
const INGEST_KEY = 'aidlp_ingest_token';

// The second scan engine: the local Rust sanitizer, reached over Chrome native
// messaging. Loaded as a sibling script rather than inlined because it is a
// self-contained transport with its own port, queue and IndexedDB hand-off, and
// none of that belongs in the HTTP path below. It publishes AIDLP_NATIVE.
//
// importScripts must run during the worker's first evaluation — moving this
// inside a function throws at runtime.
try {
  importScripts('image-guard.js', 'native.js');
} catch (error) {
  console.error('[AI-DLP:bg] could not load native.js — the local engine is unavailable:', error);
}

// Which engine scans FILES. 'api' keeps the existing behaviour (POST to the DLP
// server); 'native' hands the bytes to the local host instead. Prompt TEXT is
// not affected by this setting: it is always scanned by the local host (see
// sendText), so prompt text never leaves the machine.
const NATIVE = () => globalThis.AIDLP_NATIVE || null;
importScripts('policy.js', 'request-core.js', 'request-worker.js', 'request-registration.js', 'vision-core.js', 'vision-worker.js');

async function scanEngine() {
  const n = NATIVE();
  if (!n) return 'api';
  try {
    return await n.engine();
  } catch (_) {
    return 'api';
  }
}

// Cached because a service worker restarts constantly and every scan needs
// this — an unnecessary storage read on the critical path of a blocked submit
// is worth avoiding. Invalidated by the storage listener below.
let cachedApiBase = null;

// Rejects anything that is not an http(s) origin. A malformed value here would
// make every fetch throw, which the gate reports as a scan failure — a
// confusing way to discover a typo in a settings field.
function normaliseApiBase(value) {
  if (typeof value !== 'string' || !value.trim()) return null;
  try {
    const u = new URL(value.trim());
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
    return u.origin;                     // drops any path, query and trailing slash
  } catch (_) {
    return null;
  }
}

async function apiBase() {
  if (cachedApiBase) return cachedApiBase;
  try {
    const stored = await chrome.storage.local.get([API_BASE_KEY]);
    cachedApiBase = normaliseApiBase(stored && stored[API_BASE_KEY]) || DEFAULT_API_BASE_URL;
  } catch (_) {
    cachedApiBase = DEFAULT_API_BASE_URL;
  }
  return cachedApiBase;
}

// Picked up without reloading the extension when the popup changes it.
try {
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area !== 'local' || !changes[API_BASE_KEY]) return;
    cachedApiBase = normaliseApiBase(changes[API_BASE_KEY].newValue) || DEFAULT_API_BASE_URL;
    console.log('[AI-DLP:bg] API base is now', cachedApiBase);
    notifyPolicyChanged();
  });
} catch (_) {}

// --------------------------------------------------
// COVERAGE — AI tools beyond the ones in the manifest
//
// The manifest's content_scripts list is an allowlist, so a tool that is not in
// it gets no gate at all, and gets it silently. That is the wrong failure for a
// DLP product: the extension looks installed and healthy while nothing is
// watching. The policy's `sites` list closes the gap without an extension
// release - the worker registers a content script for those hosts at run time.
//
// <all_urls> is already in host_permissions, so this needs no new consent from
// anyone; only the "scripting" permission, which is not a user-visible grant.
// --------------------------------------------------

const POLICY_KEY = 'aidlp_policy';
const POLICY_SYNC_KEY = 'aidlp_policy_sync';
const SITE_SCRIPT_ID = 'aidlp-policy-sites';

function notifyPolicyChanged(version) {
  try {
    if (chrome.storage && chrome.storage.local && typeof chrome.storage.local.set === 'function') {
      chrome.storage.local.set({ [POLICY_SYNC_KEY]: { version: version ?? null, at: Date.now() } });
    }
  } catch (_) {}
}

// Must match the manifest's own list, in the same order: these run as one
// content script and content.js depends on policy.js and adapters.js being
// evaluated before it.
const CONTENT_FILES = ['image-guard.js', 'policy.js', 'adapters.js', 'discovery.js', 'vision-core.js', 'visual-discovery.js', 'panel.js', 'content.js'];

/** Hosts the manifest already covers, read from the manifest so the two cannot drift. */
function manifestPatterns() {
  try {
    const m = chrome.runtime.getManifest();
    return (m.content_scripts || []).reduce((acc, cs) => acc.concat(cs.matches || []), []);
  } catch (_) {
    return [];
  }
}

function coveredByManifest(host) {
  return manifestPatterns().some((pattern) => {
    const m = /^https?:\/\/([^/]+)\//.exec(pattern);
    if (!m) return false;
    const h = m[1].toLowerCase();
    // Registering a host the manifest already lists would inject the content
    // script twice on that page, and everything in it would run in duplicate.
    if (h.startsWith('*.')) {
      const base = h.slice(2);
      return host === base || host.endsWith('.' + base);
    }
    return h === host;
  });
}

async function policySites() {
  try {
    const stored = await chrome.storage.local.get([POLICY_KEY]);
    const sites = stored && stored[POLICY_KEY] && stored[POLICY_KEY].sites;
    return Array.isArray(sites) ? sites : [];
  } catch (_) {
    return [];
  }
}

/** Bring the registered site script in line with the policy. Safe to call often. */
async function syncSiteScripts() {
  if (!chrome.scripting || !chrome.scripting.registerContentScripts) {
    console.warn('[AI-DLP:bg] chrome.scripting is unavailable — policy sites cannot be covered');
    return { ok: false, hosts: [] };
  }

  const hosts = [];
  for (const site of await policySites()) {
    const host = site && typeof site === 'object' ? site.host : site;
    if (typeof host !== 'string' || !host) continue;
    if (coveredByManifest(host)) continue;
    if (!hosts.includes(host)) hosts.push(host);
  }

  let existing = [];
  try {
    existing = await chrome.scripting.getRegisteredContentScripts({ ids: [SITE_SCRIPT_ID] });
  } catch (_) { /* nothing registered yet */ }

  try {
    if (!hosts.length) {
      if (existing.length) await chrome.scripting.unregisterContentScripts({ ids: [SITE_SCRIPT_ID] });
      return { ok: true, hosts: [] };
    }

    const spec = {
      id: SITE_SCRIPT_ID,
      matches: hosts.map((h) => `https://${h}/*`),
      js: CONTENT_FILES,
      runAt: 'document_start',
      allFrames: true,
      persistAcrossSessions: true
    };

    if (existing.length) await chrome.scripting.updateContentScripts([spec]);
    else await chrome.scripting.registerContentScripts([spec]);

    console.log(`[AI-DLP:bg] covering ${hosts.length} policy site(s):`, hosts.join(', '));
    return { ok: true, hosts };
  } catch (error) {
    // A bad pattern rejects the WHOLE call, so one malformed host would drop
    // coverage for every other site in the list. Say so loudly.
    console.error('[AI-DLP:bg] could not register policy sites:', error);
    return { ok: false, hosts: [], error: String((error && error.message) || error) };
  }
}

// Registration does not survive an update, and persistAcrossSessions only
// covers a browser restart, so re-sync on every worker start as well.
try {
  chrome.runtime.onInstalled.addListener(() => { syncSiteScripts(); });
  chrome.runtime.onStartup.addListener(() => { syncSiteScripts(); });
} catch (_) {}
syncSiteScripts();

try {
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area === 'local' && changes[POLICY_KEY]) syncSiteScripts();
  });
} catch (_) {}

/**
 * Is this host gated, and by what?
 *
 * The popup asks so it can say "not protecting this site" instead of looking
 * identical whether or not anything is watching.
 */
async function coverageFor(host) {
  const clean = String(host || '').toLowerCase().replace(/^www\./, '');
  if (!clean) return { covered: false, source: null };

  for (const h of [host, clean]) {
    if (h && coveredByManifest(h)) return { covered: true, source: 'built-in' };
  }
  for (const site of await policySites()) {
    const h = site && typeof site === 'object' ? site.host : site;
    if (typeof h === 'string' && (h === host || h === clean)) {
      return { covered: true, source: 'policy', label: (site && site.label) || null };
    }
  }
  return { covered: false, source: null };
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (!msg) return;

  const tabId = sender.tab ? sender.tab.id : null;

  // A chat page opened: start the local host so its models are loaded by the
  // time the first prompt needs them.
  if (msg.type === 'AI_DLP_WARM') {
    const n = NATIVE();
    if (n && typeof n.warmText === 'function') n.warmText();
    return;
  }

  if (msg.type === 'AI_DLP_COVERAGE') {
    coverageFor(msg.host).then(sendResponse);
    return true;
  }

  if (msg.type === 'AI_DLP_SYNC_SITES') {
    syncSiteScripts().then(sendResponse);
    return true;
  }

  // Content scripts cannot reach the network, so every backend call — scans,
  // policies, history — is proxied through here.
  if (msg.type === 'AI_DLP_POLICIES') {
    fetchPolicies().then(sendResponse);
    return true;
  }

  if (msg.type === 'AI_DLP_POLICY_UPDATE') {
    updatePolicy(msg.id, msg.patch).then(sendResponse);
    return true;
  }

  if (msg.type === 'AI_DLP_ADMIN_LOGIN') {
    adminLogin(msg.creds || msg).then(sendResponse);
    return true;
  }

  if (msg.type === 'AI_DLP_ADMIN_LOGOUT') {
    adminLogout().then(sendResponse);
    return true;
  }

  if (msg.type === 'AI_DLP_ADMIN_STATUS') {
    adminStatus().then(sendResponse);
    return true;
  }

  if (msg.type === 'AI_DLP_POLICY_CREATE') {
    createPolicy(msg.policy).then(sendResponse);
    return true;
  }

  if (msg.type === 'AI_DLP_POLICY_UPLOAD') {
    uploadPolicies(msg.payload).then(sendResponse);
    return true;
  }

  if (msg.type === 'AI_DLP_POLICY_DELETE') {
    deletePolicy(msg.id).then(sendResponse);
    return true;
  }

  if (msg.type === 'AI_DLP_OPEN_DASHBOARD') {
    apiBase().then((base) => {
      if (chrome.tabs && typeof chrome.tabs.create === 'function') {
        chrome.tabs.create({ url: `${base}/admin` });
      }
      sendResponse({ ok: true, url: `${base}/admin` });
    });
    return true;
  }

  // The popup needs to show what is actually in use, including the compiled-in
  // default when nothing has been stored yet.
  if (msg.type === 'AI_DLP_GET_API_BASE') {
    apiBase().then((base) => sendResponse({
      ok: true, base, default: DEFAULT_API_BASE_URL, isDefault: base === DEFAULT_API_BASE_URL
    }));
    return true;
  }

  // "Test connection" in the popup. Deliberately does not save — a user should
  // be able to check a host before committing to it.
  if (msg.type === 'AI_DLP_TEST_API_BASE') {
    testApiBase(msg.base).then(sendResponse);
    return true;
  }

  if (msg.type === 'AI_DLP_HISTORY_GET') {
    fetchHistory(msg.limit).then(sendResponse);
    return true;
  }

  if (msg.type === 'AI_DLP_HISTORY_ADD') {
    // Fire-and-forget: the console already shows the entry from its local copy,
    // so a backend hiccup must not delay or break the UI.
    postHistory(msg.entry);
    return;
  }

  if (msg.type === 'AI_DLP_HISTORY_CLEAR') {
    clearHistory().then(sendResponse);
    return true;
  }

  // ---- local (native) engine, all popup-driven ----------------------------

  // What the popup shows in the engine card: which engine is selected, and
  // whether the local host actually answers.
  if (msg.type === 'AI_DLP_NATIVE_STATUS') {
    nativeStatus(msg.force === true, msg.hostName).then(sendResponse);
    return true;
  }

  if (msg.type === 'AI_DLP_NATIVE_START_JOB') {
    withNative((n) => n.startJob(msg.ticket || {})).then(sendResponse);
    return true;
  }

  if (msg.type === 'AI_DLP_NATIVE_JOBS') {
    withNative(async (n) => ({ ok: true, jobs: await n.listJobs() })).then(sendResponse);
    return true;
  }

  if (msg.type === 'AI_DLP_NATIVE_CLEAR_JOBS') {
    withNative((n) => n.clearDone()).then(sendResponse);
    return true;
  }

  if (msg.type !== 'AI_DLP_FORWARD') return;

  const payload = msg.payload || {};

  // Files do not come through here any more — they stream over the
  // aidlp-file-scan port, because neither the upload nor the cleaned copy that
  // comes back fits comfortably in a single message.
  const scan =
    payload.kind === 'text' ? sendText(payload, tabId) :
    Promise.resolve({ ok: false, kind: payload.kind, error: `unsupported kind: ${payload.kind}` });

  scan
    .then((result) => sendResponse(result))
    .catch((error) => {
      console.error('[AI-DLP:bg] scan threw:', error);
      sendResponse({ ok: false, kind: payload.kind, error: String(error) });
    });

  return true;   // keep the port open for the async reply
});

// --------------------------------------------------
// POLICIES / HISTORY
// --------------------------------------------------
// Each resolves to { ok, ... } and never rejects: the console has to render an
// error state, not lose the promise.

const REQUEST_TIMEOUT_MS = 8000;

// Probe a candidate host without storing it. /health is the cheapest endpoint
// that proves it is actually this API and not just something answering on the
// port — a reachable-but-wrong host is the failure worth catching here.
async function testApiBase(candidate) {
  const base = normaliseApiBase(candidate);
  if (!base) return { ok: false, error: 'Not a valid http(s) URL' };

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
  try {
    const response = await fetch(`${base}/health`, { signal: controller.signal });
    if (!response.ok) return { ok: false, base, error: `HTTP ${response.status}` };

    const data = await response.json().catch(() => null);
    if (!data || data.status !== 'OK') {
      return { ok: false, base, error: 'Responded, but does not look like the DLP API' };
    }
    return {
      ok: true, base,
      scanner: data.scanner ? !!data.scanner.available : null
    };
  } catch (error) {
    const reason = error && error.name === 'AbortError' ? 'timed out' : String(error.message || error);
    return { ok: false, base, error: reason };
  } finally {
    clearTimeout(timer);
  }
}

async function apiGet(path) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
  try {
    const response = await fetch(`${await apiBase()}${path}`, { signal: controller.signal });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    return { ok: true, data: await response.json() };
  } catch (error) {
    const reason = error && error.name === 'AbortError' ? 'timed out' : String(error.message || error);
    console.warn(`[AI-DLP:bg] GET ${path} failed:`, reason);
    return { ok: false, error: reason };
  } finally {
    clearTimeout(timer);
  }
}

async function fetchPolicies() {
  const res = await apiGet('/api/policies');
  if (!res.ok) return res;
  const d = res.data || {};
  return {
    ok: true, policies: d.policies || [], version: d.version,
    generatedAt: d.generatedAt, adminTokenRequired: !!d.adminTokenRequired
  };
}

// Admin-only write. The role that gates the UI lives in extension storage and
// is trivially forged, so this carries the optional shared secret the server
// checks — the UI role decides what to SHOW, the token decides what is ALLOWED.
async function updatePolicy(id, patch) {
  if (!id || !patch) return { ok: false, error: 'missing policy id or patch' };

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
  try {
    const stored = await chrome.storage.local.get(['aidlp_admin_token']);
    const headers = { 'Content-Type': 'application/json' };
    if (stored && stored.aidlp_admin_token) headers['x-aidlp-admin-token'] = stored.aidlp_admin_token;

    const response = await fetch(`${await apiBase()}/api/policies/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      headers,
      body: JSON.stringify(patch),
      signal: controller.signal
    });

    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      return { ok: false, error: data.message || `HTTP ${response.status}` };
    }
    console.log(`[AI-DLP:bg] policy ${id} updated →`, patch);
    notifyPolicyChanged(data.version);
    return { ok: true, policy: data.policy, version: data.version };
  } catch (error) {
    const reason = error && error.name === 'AbortError' ? 'timed out' : String(error.message || error);
    console.warn(`[AI-DLP:bg] policy update failed:`, reason);
    return { ok: false, error: reason };
  } finally {
    clearTimeout(timer);
  }
}

async function adminRequest(path, method, body) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
  try {
    const stored = await chrome.storage.local.get(['aidlp_admin_token']);
    const headers = { 'Content-Type': 'application/json' };
    if (stored && stored.aidlp_admin_token) headers['x-aidlp-admin-token'] = stored.aidlp_admin_token;

    const opts = { method, headers, signal: controller.signal };
    if (body !== undefined) opts.body = JSON.stringify(body);
    const response = await fetch(`${await apiBase()}${path}`, opts);
    const data = await response.json().catch(() => ({}));
    if (!response.ok) return { ok: false, status: response.status, error: data.message || `HTTP ${response.status}` };
    return { ok: true, ...data };
  } catch (error) {
    const reason = error && error.name === 'AbortError' ? 'timed out' : String(error.message || error);
    return { ok: false, error: reason };
  } finally {
    clearTimeout(timer);
  }
}

async function adminLogin(creds) {
  const payload = creds && typeof creds === 'object' ? creds : {};
  const res = await adminRequest('/api/admin/login', 'POST', {
    username: payload.username || 'admin',
    password: payload.password || '',
    token: payload.token || undefined
  });
  if (!res.ok || !res.token) return res;
  await chrome.storage.local.set({
    aidlp_admin_token: res.token,
    aidlp_admin_user: res.user || payload.username || 'admin',
    aidlp_role: 'admin'
  });
  return res;
}

async function adminLogout() {
  await adminRequest('/api/admin/logout', 'POST');
  await chrome.storage.local.remove(['aidlp_admin_token', 'aidlp_admin_user']);
  await chrome.storage.local.set({ aidlp_role: 'employee' });
  return { ok: true };
}

async function adminStatus() {
  const stored = await chrome.storage.local.get(['aidlp_admin_token', 'aidlp_admin_user', 'aidlp_role']);
  if (!stored || !stored.aidlp_admin_token) {
    return { ok: true, authenticated: false, user: null, role: (stored && stored.aidlp_role) || 'employee' };
  }
  const res = await adminRequest('/api/admin/verify', 'GET');
  if (!res.ok) return { ok: false, authenticated: false, error: res.error };
  return {
    ok: true,
    authenticated: !!res.authenticated,
    user: res.user || stored.aidlp_admin_user || 'admin',
    role: (stored && stored.aidlp_role) || 'employee'
  };
}

async function createPolicy(policyDef) {
  if (!policyDef) return { ok: false, error: 'missing policy definition' };
  const res = await adminRequest('/api/policies', 'POST', policyDef);
  if (res.ok) notifyPolicyChanged(res.version);
  return res;
}

async function uploadPolicies(payload) {
  if (!payload) return { ok: false, error: 'missing upload payload' };
  const res = await adminRequest('/api/policies/upload', 'POST', payload);
  if (res.ok) notifyPolicyChanged(res.version);
  return res;
}

async function deletePolicy(id) {
  if (!id) return { ok: false, error: 'missing policy id' };
  const res = await adminRequest(`/api/policies/${encodeURIComponent(id)}`, 'DELETE');
  if (res.ok) notifyPolicyChanged(res.version);
  return res;
}

// The shared audit log is admin-only on the server. An employee's console
// shows this device's history alone and makes no request at all; an admin
// signed in on this extension also sees the server copy.
async function fetchHistory(limit) {
  const stored = await chrome.storage.local.get(['aidlp_admin_token']);
  if (!stored || !stored.aidlp_admin_token) {
    return { ok: true, entries: [], remoteStatus: 'admin-only' };
  }
  const res = await adminRequest(`/api/history?limit=${Math.min(Number(limit) || 100, 500)}&includeClean=1`, 'GET');
  if (!res.ok) {
    // A stale admin session is not an outage: fall back to local history.
    if (res.status === 401 || res.status === 403) return { ok: true, entries: [], remoteStatus: 'admin-only' };
    return res;
  }
  return { ok: true, entries: res.entries || [], remoteStatus: 'ok' };
}

async function postHistory(entry) {
  try {
    const stored = await chrome.storage.local.get([INGEST_KEY, 'aidlp_admin_token']);
    const headers = { 'Content-Type': 'application/json' };
    const key = stored && typeof stored[INGEST_KEY] === 'string' ? stored[INGEST_KEY].trim() : '';
    if (key) headers['x-aidlp-ingest-token'] = key;
    if (stored && stored.aidlp_admin_token) headers['x-aidlp-admin-token'] = stored.aidlp_admin_token;
    const response = await fetch(`${await apiBase()}/api/history`, {
      method: 'POST',
      headers,
      body: JSON.stringify(entry || {})
    });
    if (response.status === 401 || response.status === 503) {
      // No (or a wrong) audit key on this device, or none set on the server.
      // Local history still has the event.
      console.warn(`[AI-DLP:bg] server did not record history (HTTP ${response.status}): set the audit key in the popup`);
    }
  } catch (error) {
    // Local history still has it; the backend copy is best-effort.
    console.warn('[AI-DLP:bg] could not record history:', String(error));
  }
}

// Clearing is local only (policy.js empties chrome.storage). The server log is
// the organisation's audit trail and is cleared from the admin console.
async function clearHistory() {
  return { ok: true, scope: 'local' };
}

// --------------------------------------------------
// TEXT
// --------------------------------------------------

// Prompt text is scanned by the LOCAL engine (the Rust host, over native
// messaging) and never sent to the DLP server. This used to POST every prompt
// to /api/text, which put raw prompt text on the network — the one thing an
// endpoint DLP tool must not do. The host answers in the same shape, so
// everything below the call is unchanged.
//
// There is deliberately NO fallback to the server. If the host is missing or
// broken this is a failed scan, and the page's failOpen policy decides what
// happens to the prompt; quietly posting it to a server instead would undo the
// whole point of the change.
async function sendText(payload, tabId) {
  try {
    const n = NATIVE();
    if (!n || typeof n.scanText !== 'function') {
      throw new Error('the local engine did not load (native.js)');
    }

    const result = await n.scanText({
      text: payload.text,
      tool: payload.tool,
      event: payload.event || 'unknown',
      policies: payload.policies
    });
    const removedValues = result.removedValues || [];

    // Belt-and-braces: the submit gate redacts from the verdict it awaits, but
    // a scan started by typing has no gate waiting on it, so tell the page.
    const replacements = result.replacements || [];
    // Per-match detail travels with the message so the page can record WHAT was
    // done and to which policy. Without it an out-of-band edit changes the
    // user's prompt and leaves no entry in history and no status message.
    // `value` goes to the page that typed it (the same values already travel in
    // removedValues), so its review card can offer to keep an original. It is
    // never put in history.
    const detailed = (result.matches || []).map((m) => ({
      pattern: m.pattern, value: m.value, policyId: m.policyId, policyName: m.policyName,
      action: m.action, source: m.source || 'regex'
    }));

    const hasBlockedIdle = (payload.event !== 'submit') && detailed.some((m) => m.action === 'block');
    if (result.danger && (removedValues.length || replacements.length || hasBlockedIdle) && tabId) {
      chrome.tabs.sendMessage(tabId, {
        action: 'REDACT_TEXT',
        removedValues,
        // Substitutions travel separately: these get swapped in, not deleted.
        replacements,
        matchedPatterns: result.matchedPatterns,
        matches: detailed,
        event: payload.event || 'unknown',
        llm: result.llm || { status: 'disabled' }
      });
    }

    console.log(`[AI-DLP:bg] text scanned locally (${payload.tool}, ${payload.event}) → danger=${!!result.danger}`);

    return {
      ok: true,
      kind: 'text',
      engine: 'native',
      danger: !!result.danger,
      removedValues,
      replacements,
      matchedPatterns: result.matchedPatterns || [],
      llm: result.llm || { status: 'disabled' },
      // Per-match detail, so the policy engine can treat a credit card
      // differently from an email address. Values are needed for redaction;
      // they are never written to history.
      // `replacement` is the engine's salted-hash token for a 'replace' policy;
      // undefined for a plain removal. The extension cannot derive it itself.
      matches: (result.matches || []).map((m) => ({
        pattern: m.pattern, value: m.value, replacement: m.replacement,
        policyId: m.policyId, policyName: m.policyName, action: m.action,
        source: m.source || 'regex'
      })),
      // Warn-only findings: the host keeps them out of `matches` and `danger`
      // because they do not change the prompt, but the user still has to be
      // told. Category and policy only — the host sends no values here.
      warnings: (result.warnings || []).map((w) => ({
        pattern: w.pattern, policyId: w.policyId, policyName: w.policyName,
        source: w.source || 'regex'
      }))
    };
  } catch (error) {
    console.error('[AI-DLP:bg] failed to scan text locally:', error);
    return { ok: false, kind: 'text', engine: 'native', error: String(error.message || error) };
  }
}

// --------------------------------------------------
// FILE SCANS (streamed over a port)
// --------------------------------------------------
//
// Files do not travel as one message in either direction. The content script
// sends the bytes a slice at a time and the cleaned copy comes back the same
// way, so neither side has to build the whole file as a base64 string and hope
// it fits. See streamFileToWorker() in content.js for the other half.

const FILE_SCAN_PORT = 'aidlp-file-scan';
const RESULT_CHUNK_BYTES = 4 * 1024 * 1024;

chrome.runtime.onConnect.addListener((port) => {
  if (port.name !== FILE_SCAN_PORT) return;

  const tabId = port.sender && port.sender.tab ? port.sender.tab.id : null;
  let meta = null;
  let parts = [];
  let received = 0;
  let closed = false;

  port.onDisconnect.addListener(() => { closed = true; parts = []; });

  const post = (m) => { if (!closed) { try { port.postMessage(m); } catch (_) { closed = true; } } };

  port.onMessage.addListener((m) => {
    if (!m || closed) return;

    if (m.type === 'begin') {
      meta = m.file || {};
      meta.tool = m.tool;
      if (Array.isArray(m.policies)) meta.policies = m.policies;
      parts = [];
      received = 0;
      return;
    }

    if (m.type === 'chunk') {
      const bytes = base64ToBytes(m.data);
      parts.push(bytes);
      received += bytes.length;
      return;
    }

    if (m.type !== 'end') return;

    if (!meta) return post({ type: 'error', error: 'no file was announced' });

    // A short read means the page handed us a truncated file. Scanning it would
    // produce a verdict about bytes that are not what is being uploaded.
    if (meta.size && received !== meta.size) {
      return post({
        type: 'error',
        error: `only ${received} of ${meta.size} bytes arrived`
      });
    }

    const blob = new Blob(parts, { type: meta.mimeType || 'application/octet-stream' });
    parts = [];                                  // the Blob owns the bytes now

    scanBlobWithSelectedEngine(blob, meta, tabId, (p) => {
      // Best-effort: the page may have navigated away mid-scan, and a dead
      // port must not take the scan down with it.
      try { post({ type: 'progress', phase: p.phase, elapsedMs: p.elapsedMs || 0 }); } catch (_) {}
    })
      .then((verdict) => sendVerdict(post, verdict))
      .catch((error) => post({ type: 'error', error: String((error && error.message) || error) }));
  });
});

/** Verdict first, then the cleaned copy in slices, then done. */
function sendVerdict(post, verdict) {
  const clean = verdict && verdict.sanitized;
  const bytes = clean && clean.bytes;

  if (!bytes || !bytes.length) {
    if (clean) delete clean.bytes;
    return post({ type: 'verdict', verdict, hasClean: false });
  }

  // The bytes travel as their own messages; leaving them on the verdict would
  // put the whole cleaned file back into the one message this exists to avoid.
  const head = Object.assign({}, verdict, {
    sanitized: { name: clean.name, mimeType: clean.mimeType, size: clean.size }
  });
  post({ type: 'verdict', verdict: head, hasClean: true });

  for (let at = 0; at < bytes.length; at += RESULT_CHUNK_BYTES) {
    post({ type: 'clean', data: bytesToBase64(bytes.subarray(at, at + RESULT_CHUNK_BYTES)) });
  }
  post({ type: 'done' });
}

function base64ToBytes(b64) {
  const bin = atob(b64 || '');
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function bytesToBase64(bytes) {
  let bin = '';
  const CH = 0x8000;            // fromCharCode.apply blows the stack past ~100k args
  for (let i = 0; i < bytes.length; i += CH) {
    bin += String.fromCharCode.apply(null, bytes.subarray(i, i + CH));
  }
  return btoa(bin);
}

// --------------------------------------------------
// LOCAL (NATIVE) ENGINE
// --------------------------------------------------

// native.js is optional at runtime: if importScripts failed, or the browser
// refused the nativeMessaging permission, every caller here has to degrade
// rather than throw into a gate that is holding the user's upload.
async function withNative(fn) {
  const n = NATIVE();
  if (!n) return { ok: false, error: 'the local engine did not load' };
  try {
    return await fn(n);
  } catch (error) {
    return { ok: false, error: String((error && error.message) || error) };
  }
}

async function nativeStatus(force, hostName) {
  const n = NATIVE();
  if (!n) {
    return { ok: false, engine: 'api', error: 'the local engine did not load' };
  }
  const [engine, options, config] = await Promise.all([
    n.engine(), n.options(), n.config({ force, hostName })
  ]);
  return {
    ok: !!config.ok,
    engine,
    options,
    host: config.host,
    maxSizeBytes: config.ok ? config.maxSizeBytes : null,
    modes: config.ok ? config.modes : n.MODES,
    error: config.ok ? null : config.error
  };
}

/**
 * Route one file scan to whichever engine is selected.
 *
 * The verdict shapes deliberately converge — content.js's upload gate reads
 * `ok`, `danger`, `name` and `error` from both — but the native path adds
 * `sanitized`, the cleaned copy of the file, which the API path has no
 * equivalent for.
 *
 * Falling back to the API when the local engine is selected would be the wrong
 * kindness: the user picked 'native' precisely so the bytes stay on the
 * machine, and quietly posting them to a server instead is the one failure
 * mode this setting exists to prevent. A broken local host reports a failed
 * scan and lets the onUnscannable policy decide.
 */
async function scanBlobWithSelectedEngine(blob, meta, tabId, onProgress) {
  const engine = await scanEngine();
  const image = await AIDLP_IMAGE.isImage(blob, meta);
  if (image) {
    const n = NATIVE();
    const fail = (error) => ({ok:false, kind:'file', name:meta.name, imageProtection:true, forceBlock:true, error});
    if (!n) return fail('Image protection requires the local OCR host');
    const verdict = await n.scanBlob(blob, {...meta, imageProtection:true}, onProgress);
    if (!verdict.ok || !verdict.scanComplete || !verdict.sanitized) return fail(verdict.error || 'Image scan did not complete');
    if (engine !== 'native') {
      const clean = verdict.sanitized;
      // The host has already read and re-encoded the pixels. The server only
      // checks the file name, so its "contents not scanned" is the expected
      // answer here, not a failed scan. A refusal or no answer still blocks.
      const check = await sendFile(new Blob([clean.bytes], {type:clean.mimeType}), {name:clean.name, mimeType:clean.mimeType, nameCheckOnly:true}, tabId);
      if (check.danger) return fail('The DLP server does not allow this file type');
      if (!check.ok) return fail('The DLP server could not check this image');
    }
    return verdict;
  }
  if (engine !== 'native') return sendFile(blob, meta, tabId);

  const n = NATIVE();
  if (!n) {
    return {
      ok: false, kind: 'file', engine: 'native', name: meta.name,
      unscanned: true, error: 'the local engine did not load'
    };
  }
  // The page is holding the user's upload while this runs, and on a large file
  // it runs for minutes. Progress is not decoration here: without it the page
  // has no way to tell a working host from a dead one, and it has to guess.
  return n.scanBlob(blob, meta, onProgress);
}

// --------------------------------------------------
// FILE
// --------------------------------------------------

async function sendFile(blob, meta, tabId) {
  const fileData = meta || {};

  try {
    const formData = new FormData();
    formData.append('file', blob, fileData.name || 'upload.bin');
    formData.append('tool', fileData.tool || 'unknown');

    const response = await fetch(`${await apiBase()}/api/file`, { method: 'POST', body: formData });
    const result = await response.json();

    if (!response.ok) {
      if (result.danger) {
        console.warn(`[AI-DLP:bg] "${fileData.name}" flagged`);
        // Backstop: the upload gate should have kept it out of the page, but if
        // one slipped through, pull the attachment back out.
        if (tabId) chrome.tabs.sendMessage(tabId, { action: 'REMOVE_FILE', fileName: fileData.name });
        return {
          ok: true, kind: 'file', engine: 'api', danger: true,
          category: 'Infected file', name: fileData.name
        };
      }
      throw new Error(`HTTP ${response.status}: ${result.message}`);
    }

    // The caller scanned the contents on this machine and only needs the
    // server's answer on the file name. Anything but an explicit yes fails.
    if (fileData.nameCheckOnly) {
      if (result.success !== true || result.danger) throw new Error('unexpected reply to the file name check');
      console.log(`[AI-DLP:bg] file name allowed ("${fileData.name}")`);
      return { ok: true, kind: 'file', engine: 'api', danger: false, name: fileData.name };
    }

    // A 200 does NOT mean "clean" — it can mean "nothing checked the bytes"
    // (the server only checks names). Reporting that as clean silently disables the
    // gate's onUnscannable policy, so surface it as a failed scan and let the
    // policy decide. `scanned` absent = an older server that always scanned.
    const scan = result.scan || {};
    const scanned = result.scanned !== undefined ? result.scanned : scan.scanned;

    if (scanned === false) {
      const why = scan.reason || 'no scanner';
      console.warn(`[AI-DLP:bg] "${fileData.name}" was NOT scanned (${why})`);
      return {
        ok: false, kind: 'file', engine: 'api', name: fileData.name,
        unscanned: true, error: `unscanned (${why})`
      };
    }

    console.log(`[AI-DLP:bg] file scanned ("${fileData.name}") → clean`);
    return { ok: true, kind: 'file', engine: 'api', danger: false, name: fileData.name };
  } catch (error) {
    console.error('[AI-DLP:bg] failed to scan file:', error);
    return {
      ok: false, kind: 'file', engine: 'api', name: fileData.name,
      unscanned: true, error: String(error)
    };
  }
}
