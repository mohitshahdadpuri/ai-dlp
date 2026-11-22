/**
 * End-to-end check of on-device prompt scanning against a REAL host build.
 *
 *   node test/host-text-e2e.js [path\to\AIDLPAssist.exe]
 *
 * Default path: ../aidlp-sanitizer/target/release/AIDLPAssist.exe
 *
 * Talks to the exe exactly the way Chrome does — 4-byte little-endian length,
 * then UTF-8 JSON, over stdin/stdout — and checks that a prompt is scanned,
 * policy is applied, and NOTHING of the prompt reaches the host's log file.
 *
 * The exe reads patterns.json (and aidlp-host.json, if present) from its own
 * folder, as it does when Chrome launches it; install-windows.ps1 puts them
 * there. Skips with a message, rather than failing, when no exe is built.
 */
const fs = require('fs');
const path = require('path');
const { spawn } = require('child_process');

const exe = path.resolve(process.argv[2] ||
  path.join(__dirname, '..', '..', 'aidlp-sanitizer', 'target', 'release', 'AIDLPAssist.exe'));

if (!fs.existsSync(exe)) {
  console.log(`SKIP  no host build at ${exe} — build it (cargo build --release) or pass its path`);
  process.exit(0);
}

let failures = 0;
function check(name, cond, detail = '') {
  console.log(`${cond ? 'PASS' : 'FAIL'}  ${name}${detail ? ' — ' + detail : ''}`);
  if (!cond) failures++;
}

/** A framed native-messaging session with one host process. */
function session() {
  // --native-host is one of the arguments main.rs takes as "launched by Chrome".
  const child = spawn(exe, ['--native-host'], { cwd: path.dirname(exe), stdio: ['pipe', 'pipe', 'pipe'] });
  let buf = Buffer.alloc(0);
  const waiting = [];
  const inbox = [];
  let stderr = '';
  child.stderr.on('data', (d) => { stderr += d; });

  child.stdout.on('data', (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    while (buf.length >= 4) {
      const len = buf.readUInt32LE(0);
      if (buf.length < 4 + len) break;
      const msg = JSON.parse(buf.subarray(4, 4 + len).toString('utf8'));
      buf = buf.subarray(4 + len);
      const w = waiting.shift();
      if (w) w(msg); else inbox.push(msg);
    }
  });

  return {
    child,
    stderr: () => stderr,
    send(msg) {
      const body = Buffer.from(JSON.stringify(msg), 'utf8');
      const head = Buffer.alloc(4);
      head.writeUInt32LE(body.length, 0);
      child.stdin.write(Buffer.concat([head, body]));
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error(`no reply to ${msg.type} in 10s`)), 10000);
        const done = (m) => { clearTimeout(timer); resolve(m); };
        if (inbox.length) done(inbox.shift()); else waiting.push(done);
      });
    },
    close() { child.stdin.end(); },
  };
}

// The shape GET /api/policies returns, trimmed to what these prompts touch.
const POLICIES = [
  { id: 'pol-tax-id', name: 'Tax identifiers', status: 'active', action: 'redact', detectors: ['PAN', 'GSTIN'] },
  { id: 'pol-payment-card', name: 'Payment card numbers', status: 'active', action: 'block',
    detectors: ['CreditCard', 'Visa', 'Mastercard', 'Amex'] },
  { id: 'pol-contact', name: 'Personal contact details', status: 'active', action: 'replace',
    detectors: ['EMAIL', 'Mobile', 'UPI'] },
  { id: 'pol-infra', name: 'Infrastructure addresses', status: 'active', action: 'warn', detectors: ['IPv4', 'IPv6'] },
  { id: 'pol-loose-numeric', name: 'Loose numeric', status: 'inactive', action: 'allow', detectors: ['IIN', 'Postal'] },
];

const SECRET_PAN = 'ZQXPW9876K';
const SECRET_EMAIL = 'priya.e2e@acmebank.in';

(async () => {
  const logPath = path.join(path.dirname(exe), 'aidlp-host.log');
  const logBefore = fs.existsSync(logPath) ? fs.statSync(logPath).size : 0;

  const s = session();
  try {
    const cfg = await s.send({ type: 'config', id: 'cfg-1' });
    check('config: the host says it can scan prompts',
      Array.isArray(cfg.capabilities) && cfg.capabilities.includes('scan_text'), JSON.stringify(cfg));

    const t0 = Date.now();
    const pan = await s.send({ type: 'scan_text', id: 't1', tool: 'e2e', event: 'submit',
      text: `my PAN is ${SECRET_PAN} please check`, policies: POLICIES });
    const firstMs = Date.now() - t0;
    check('scan: a PAN is found and removed under a redact policy',
      pan.type === 'scan_text' && pan.id === 't1' && pan.danger === true
        && pan.removedValues.includes(SECRET_PAN) && !pan.sanitizedText.includes(SECRET_PAN),
      JSON.stringify(pan));
    check('scan: the finding names the policy that acted',
      pan.matches.some((m) => m.pattern === 'PAN' && m.policyId === 'pol-tax-id' && m.action === 'redact'),
      JSON.stringify(pan.matches));

    const t1 = Date.now();
    const ip = await s.send({ type: 'scan_text', id: 't2', text: 'server 10.20.30.40 is down', policies: POLICIES });
    const warmMs = Date.now() - t1;
    check('scan: a warn policy flags an IP and leaves it in the prompt',
      ip.danger === false && ip.warnings.some((w) => w.pattern === 'IPv4')
        && ip.sanitizedText === 'server 10.20.30.40 is down', JSON.stringify(ip));

    const mail = await s.send({ type: 'scan_text', id: 't3', text: `mail ${SECRET_EMAIL} today`, policies: POLICIES });
    const rep = mail.replacements && mail.replacements[0];
    check('scan: a replace policy swaps an email for a stable [EMAIL_xxxxxx] token',
      mail.danger === true && rep && rep.value === SECRET_EMAIL && /^\[EMAIL_[0-9A-F]{6}\]$/.test(rep.with)
        && mail.sanitizedText === `mail ${rep.with} today`, JSON.stringify(mail));

    const again = await s.send({ type: 'scan_text', id: 't4', text: `cc ${SECRET_EMAIL}`, policies: POLICIES });
    check('scan: the same value gets the same token in a later prompt',
      again.replacements[0] && rep && again.replacements[0].with === rep.with);

    const clean = await s.send({ type: 'scan_text', id: 't5', text: 'summarise the rivers of India', policies: POLICIES });
    check('scan: a clean prompt is clean', clean.danger === false && clean.removedValues.length === 0,
      JSON.stringify(clean));

    const none = await s.send({ type: 'scan_text', id: 't6', text: 'host 10.20.30.40' });
    check('scan: with no policies at all, a hit fails closed and is removed',
      none.danger === true && none.sanitizedText === 'host ', JSON.stringify(none));

    const bad = await s.send({ type: 'scan_text', id: 't7' });
    check('scan: a message without text is an error for that id, and the host lives on',
      bad.type === 'error' && bad.id === 't7', JSON.stringify(bad));
    const alive = await s.send({ type: 'config', id: 'cfg-2' });
    check('scan: still serving after the error', alive.type === 'config');

    console.log(`INFO  first scan ${firstMs} ms (loads patterns), warm scan ${warmMs} ms`);
  } catch (error) {
    check('session ran to completion', false, `${error.message}\n${s.stderr()}`);
  } finally {
    s.close();
  }

  await new Promise((r) => s.child.on('exit', r));

  if (fs.existsSync(logPath)) {
    const added = fs.readFileSync(logPath).subarray(logBefore).toString('utf8');
    check('privacy: the host log recorded the scans', /scan_text id=/.test(added), `${added.length} bytes`);
    check('privacy: the host log contains neither the prompt nor any matched value',
      !added.includes(SECRET_PAN) && !added.includes(SECRET_EMAIL) && !added.includes('10.20.30.40')
        && !added.includes('please check'));
  } else {
    console.log('INFO  no aidlp-host.log beside the exe — log privacy not checked (copy aidlp-host.json there)');
  }

  console.log(failures ? `\n${failures} check(s) failed` : '\nall checks passed');
  process.exit(failures ? 1 : 0);
})();
