/**
 * Loads background.js in a stubbed service-worker context and checks that the
 * API base is read from storage, falls back on garbage, and re-reads when the
 * popup changes it. Real fetches go to a live server on two different ports so
 * "which host did it actually call" is observable rather than asserted.
 *
 * SOURCE ONLY. It reaches the module-private apiBase/normaliseApiBase/
 * testApiBase by name, which Terser mangles — run it before the build, not
 * against dist/. panel-ui-test.js is the suite that works either way.
 */
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const http = require('http');

// This file lives in test/, background.js lives one level up — same convention
// as the other suites.
const ROOT = path.join(__dirname, '..');

let pass = 0, fail = 0;
const ok = (n, c, x) => { if (c) { pass++; console.log(`  ok   ${n}`); } else { fail++; console.log(`  FAIL ${n}${x ? ' — ' + x : ''}`); } };

// Two stand-in servers, so a request proves which base was used.
function server(label) {
  const hits = [];
  const posts = [];
  const s = http.createServer((req, res) => {
    hits.push(req.url);
    if (req.method === 'POST') posts.push({ url: req.url, headers: req.headers });
    res.setHeader('Content-Type', 'application/json');
    if (req.url === '/health') return res.end(JSON.stringify({ status: 'OK', scanner: { available: false } }));
    if (req.url.startsWith('/api/policies')) return res.end(JSON.stringify({ success: true, version: 1, policies: [], generatedAt: 'now' }));
    res.end(JSON.stringify({ success: true, label }));
  });
  return { s, hits, posts, label };
}

function loadWorker(store) {
  const listeners = [];
  const ctx = {
    console: { log() {}, warn() {}, error() {} },
    fetch, URL, AbortController, setTimeout, clearTimeout, Blob, FormData, atob, Uint8Array,
    chrome: {
      runtime: {
        onMessage: { addListener: () => {} },
        // The worker also registers the file-scan port handler at load.
        onConnect: { addListener: () => {} },
        lastError: null,
      },
      tabs: { sendMessage: () => {} },
      storage: {
        local: { get: async (keys) => Object.fromEntries((Array.isArray(keys) ? keys : [keys]).map(k => [k, store[k]])) },
        onChanged: { addListener: (fn) => listeners.push(fn) }
      }
    }
  };
  ctx.globalThis = ctx;
  ctx.self = ctx;
  // background.js pulls its helpers in with importScripts, which only exists in
  // a real service worker. Evaluate each one into the same context, as Chrome does.
  ctx.importScripts = (...files) => {
    for (const f of files) vm.runInContext(fs.readFileSync(path.join(ROOT, f), 'utf8'), ctx, { filename: f });
  };
  vm.createContext(ctx);
  const src = fs.readFileSync(path.join(ROOT, 'background.js'), 'utf8');
  // Expose the internals under test; they are module-private by design.
  vm.runInContext(src + '\n;globalThis.__apiBase = apiBase; globalThis.__norm = normaliseApiBase; globalThis.__test = testApiBase; globalThis.__default = DEFAULT_API_BASE_URL; globalThis.__postHistory = postHistory;', ctx);
  return { ctx, fire: (changes) => listeners.forEach(fn => fn(changes, 'local')) };
}

(async () => {
  const A = server('A'), B = server('B');
  await new Promise(r => A.s.listen(3861, r));
  await new Promise(r => B.s.listen(3862, r));

  console.log('\nURL normalisation');
  {
    const { ctx } = loadWorker({});
    const n = ctx.__norm;
    ok('accepts http', n('http://10.0.0.1:3000') === 'http://10.0.0.1:3000');
    ok('accepts https', n('https://dlp.example.com') === 'https://dlp.example.com');
    ok('strips a trailing path', n('http://h:3000/api/') === 'http://h:3000');
    ok('strips a trailing slash', n('http://h:3000/') === 'http://h:3000');
    ok('rejects a bare host', n('10.0.0.1:3000') === null, String(n('10.0.0.1:3000')));
    ok('rejects a non-http scheme', n('ftp://h') === null);
    ok('rejects javascript:', n('javascript:alert(1)') === null);
    ok('rejects empty', n('') === null && n(null) === null);
  }

  console.log('\nresolution');
  {
    const { ctx } = loadWorker({});
    ok('falls back to the compiled default when unset',
       (await ctx.__apiBase()) === ctx.__default, await ctx.__apiBase());
  }
  {
    const { ctx } = loadWorker({ aidlp_api_base: 'http://127.0.0.1:3861' });
    ok('uses the stored value', (await ctx.__apiBase()) === 'http://127.0.0.1:3861');
  }
  {
    const { ctx } = loadWorker({ aidlp_api_base: 'not a url' });
    ok('falls back when the stored value is garbage',
       (await ctx.__apiBase()) === ctx.__default, await ctx.__apiBase());
  }

  console.log('\nrequests actually go to the configured host');
  {
    const { ctx, fire } = loadWorker({ aidlp_api_base: 'http://127.0.0.1:3861' });
    await ctx.__test('http://127.0.0.1:3861');
    ok('hits server A', A.hits.includes('/health'), JSON.stringify(A.hits));

    // The popup changes it; the worker must not keep using its cached value.
    fire({ aidlp_api_base: { newValue: 'http://127.0.0.1:3862' } });
    ok('cache invalidated on storage change',
       (await ctx.__apiBase()) === 'http://127.0.0.1:3862', await ctx.__apiBase());

    await ctx.__test('http://127.0.0.1:3862');
    ok('hits server B after the change', B.hits.includes('/health'), JSON.stringify(B.hits));
  }

  console.log('\nconnection test');
  {
    const { ctx } = loadWorker({});
    let r = await ctx.__test('http://127.0.0.1:3861');
    ok('reports success against a real API', r.ok === true, JSON.stringify(r));
    ok('surfaces a missing scanner', r.scanner === false, JSON.stringify(r));

    r = await ctx.__test('http://127.0.0.1:9', );
    ok('reports an unreachable host', r.ok === false && !!r.error, JSON.stringify(r));

    r = await ctx.__test('nonsense');
    ok('rejects a malformed candidate', r.ok === false && /valid/i.test(r.error), JSON.stringify(r));
  }

  console.log('\nhistory posts carry the audit key');
  {
    const { ctx } = loadWorker({ aidlp_api_base: 'http://127.0.0.1:3861', aidlp_ingest_token: '  key-0123456789abcdef  ' });
    A.posts.length = 0;
    await ctx.__postHistory({ type: 'scan', items: [] });
    const p = A.posts[0];
    ok('posts to /api/history', p && p.url === '/api/history', JSON.stringify(A.posts));
    ok('sends the trimmed audit key', p && p.headers['x-aidlp-ingest-token'] === 'key-0123456789abcdef',
       p && p.headers['x-aidlp-ingest-token']);
    ok('sends no admin token when not signed in', p && !('x-aidlp-admin-token' in p.headers));
  }
  {
    const { ctx } = loadWorker({ aidlp_api_base: 'http://127.0.0.1:3861', aidlp_admin_token: 'admin-session' });
    A.posts.length = 0;
    await ctx.__postHistory({ type: 'scan', items: [] });
    const p = A.posts[0];
    ok('a signed-in admin posts with the admin token', p && p.headers['x-aidlp-admin-token'] === 'admin-session');
    ok('no audit key header when none is set', p && !('x-aidlp-ingest-token' in p.headers));
  }

  A.s.close(); B.s.close();
  console.log(`\n${pass} passed, ${fail} failed`);
  process.exit(fail ? 1 : 0);
})();
