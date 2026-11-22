'use strict';
// Boots server.js on a free port with a throwaway log directory.
const fs = require('fs');
const os = require('os');
const net = require('net');
const path = require('path');
const { spawn } = require('child_process');

const SERVER_DIR = path.resolve(__dirname, '..');

function freePort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.unref();
    s.on('error', reject);
    s.listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => resolve(port)); });
  });
}

async function startServer(env = {}, { logDir } = {}) {
  const port = await freePort();
  const dir = logDir || fs.mkdtempSync(path.join(os.tmpdir(), 'aidlp-srv-test-'));
  const proc = spawn(process.execPath, ['server.js'], {
    cwd: SERVER_DIR,
    env: {
      ...process.env,
      PORT: String(port), HOST: '127.0.0.1', AIDLP_LOG_DIR: dir, AIDLP_SCAN_MODE: 'off',
      AIDLP_ADMIN_USER: 'admin', AIDLP_ADMIN_PASS: 'secret-pass-42',
      ...env
    },
    stdio: ['ignore', 'pipe', 'pipe']
  });
  let output = '';
  proc.stdout.on('data', (d) => { output += d; });
  proc.stderr.on('data', (d) => { output += d; });
  const base = `http://127.0.0.1:${port}`;
  const deadline = Date.now() + 15000;
  for (;;) {
    try { if ((await fetch(`${base}/health`)).ok) break; } catch (_) { /* booting */ }
    if (Date.now() > deadline) { proc.kill('SIGKILL'); throw new Error('server did not boot:\n' + output); }
    await new Promise((r) => setTimeout(r, 150));
  }
  const stop = () => new Promise((resolve) => {
    if (proc.exitCode !== null) return resolve();
    proc.once('exit', () => resolve());
    proc.kill('SIGTERM');
  });
  return { base, port, logDir: dir, proc, stop, output: () => output };
}

async function login(base, password = 'secret-pass-42') {
  const r = await fetch(`${base}/api/admin/login`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'admin', password })
  }).then((x) => x.json());
  if (!r.token) throw new Error('login failed');
  return r.token;
}

function api(base, token) {
  const call = async (method, p, body) => {
    const headers = {};
    if (token) headers['x-aidlp-admin-token'] = token;
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const res = await fetch(base + p, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
    const text = await res.text();
    let json = null;
    try { json = JSON.parse(text); } catch (_) { /* csv etc */ }
    return { status: res.status, headers: res.headers, json, text };
  };
  return {
    get: (p) => call('GET', p), post: (p, b) => call('POST', p, b ?? {}),
    patch: (p, b) => call('PATCH', p, b), del: (p) => call('DELETE', p)
  };
}

module.exports = { startServer, login, api };
