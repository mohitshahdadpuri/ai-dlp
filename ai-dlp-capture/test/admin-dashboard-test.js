/**
 * Integration test for Admin Dashboard, Admin Authentication, and custom
 * Ollama policy CRUD / upload endpoints in ai-dlp-server/server.js.
 */
'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');

const PORT = 3894;
const BASE = `http://127.0.0.1:${PORT}`;
const SERVER_DIR = path.resolve(__dirname, '..', '..', 'ai-dlp-server');

let pass = 0, fail = 0;
function ok(name, cond, detail = '') {
  if (cond) { pass++; console.log(`  ok   ${name}`); }
  else { fail++; console.log(`  FAIL ${name}${detail ? ' — ' + detail : ''}`); }
}

(async () => {
  const logDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aidlp-adm-test-'));
  const srv = spawn(process.execPath, ['server.js'], {
    cwd: SERVER_DIR,
    env: {
      ...process.env,
      PORT: String(PORT),
      HOST: '127.0.0.1',
      AIDLP_LOG_DIR: logDir,
      AIDLP_SCAN_MODE: 'off',
      AIDLP_ADMIN_USER: 'admin',
      AIDLP_ADMIN_PASS: 'secret-pass-42',
      AIDLP_SESSION_SECRET: 'dashboard-test-session-secret-0123456789',
      AIDLP_ADMIN_TOKEN: '',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  try {
    const deadline = Date.now() + 15000;
    let healthy = false;
    while (Date.now() < deadline) {
      try {
        const r = await fetch(`${BASE}/health`);
        if (r.ok) { healthy = true; break; }
      } catch (_) {}
      await new Promise((r) => setTimeout(r, 200));
    }
    ok('server booted on test port', healthy);

    const dashHtml = await fetch(`${BASE}/admin`).then((r) => r.text());
    ok('GET /admin serves the admin console', dashHtml.includes('AI DLP Admin Console'));
    const legacy = await fetch(`${BASE}/dashboard`, { redirect: 'manual' });
    ok('GET /dashboard redirects to the console', legacy.status === 301 && legacy.headers.get('location') === '/admin/');

    const unauthCreate = await fetch(`${BASE}/api/policies`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'X', detectors: ['X'], action: 'block' }),
    });
    ok('unauthenticated POST /api/policies is rejected (401)', unauthCreate.status === 401);

    const badLogin = await fetch(`${BASE}/api/admin/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'admin', password: 'wrong' }),
    });
    ok('invalid password login returns 401', badLogin.status === 401);

    const goodLogin = await fetch(`${BASE}/api/admin/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'admin', password: 'secret-pass-42' }),
    }).then((r) => r.json());
    ok('valid admin login returns session token', goodLogin.success === true && !!goodLogin.token);
    const token = goodLogin.token;

    const verify = await fetch(`${BASE}/api/admin/verify`, {
      headers: { 'x-aidlp-admin-token': token },
    }).then((r) => r.json());
    ok('GET /api/admin/verify confirms session token', verify.authenticated === true && verify.user === 'admin');

    const created = await fetch(`${BASE}/api/policies`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-aidlp-admin-token': token },
      body: JSON.stringify({
        name: 'Custom Ollama Rule',
        detectors: ['ProjectCodename'],
        placeholder: 'CODENAME',
        action: 'replace',
        override: 'justify',
        llmPrompt: 'Extract secret internal project names.',
        llmExamples: [{ text: 'Launch Project Orion soon.', value: 'Project Orion' }],
      }),
    }).then((r) => r.json());
    ok('authenticated POST /api/policies creates custom Ollama policy',
      created.success === true && created.policy && created.policy.custom === true && created.policy.placeholder === 'CODENAME');

    const textUpload = await fetch(`${BASE}/api/policies/upload`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-aidlp-admin-token': token },
      body: JSON.stringify({
        text: 'CustomerDiscount | block | Detect confidential customer discount tier percentages | DISCOUNT',
      }),
    }).then((r) => r.json());
    ok('POST /api/policies/upload parses text rules', textUpload.success === true && textUpload.imported === 1);

    const listAfter = await fetch(`${BASE}/api/policies`).then((r) => r.json());
    ok('custom policies persist in GET /api/policies',
      listAfter.policies.some((p) => p.detectors.includes('ProjectCodename')) &&
      listAfter.policies.some((p) => p.detectors.includes('CustomerDiscount')));

    const del1 = await fetch(`${BASE}/api/policies/${encodeURIComponent(created.policy.id)}`, {
      method: 'DELETE',
      headers: { 'x-aidlp-admin-token': token },
    }).then((r) => r.json());
    ok('DELETE /api/policies/:id deletes custom policy', del1.success === true);

    console.log(`\n${pass} passed, ${fail} failed`);
    process.exitCode = fail ? 1 : 0;
  } finally {
    srv.kill('SIGTERM');
    fs.rmSync(logDir, { recursive: true, force: true });
  }
})();
