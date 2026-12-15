const express = require('express');
const multer = require('multer');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');   // session tokens
const os = require('os');
const historyQuery = require('./history-query');
const app = express();
const PORT = process.env.PORT || 3000;

// 0.0.0.0 = listen on every interface, so other machines can reach this.
// Set HOST=127.0.0.1 for local-only (e.g. when IIS reverse-proxies it).
const HOST = process.env.HOST || '0.0.0.0';

// Configurable so a hosted instance can write outside the app directory —
// under a service account the app folder is often not writable.
const dataDir = process.env.VERCEL === '1' ? path.join(os.tmpdir(), 'ai-dlp') : __dirname;
const logDir = process.env.AIDLP_LOG_DIR || path.join(dataDir, 'logs');

fs.mkdirSync(logDir, { recursive: true });

// Behind Vercel / a reverse proxy, req.ip and req.protocol come from the
// X-Forwarded-* headers. Only trust them where a proxy is known to set them.
if (process.env.VERCEL === '1' || process.env.AIDLP_TRUST_PROXY) {
    app.set('trust proxy', process.env.AIDLP_TRUST_PROXY || 1);
}

app.use(express.json({ limit: '20mb' }));

// CORS. Only the endpoint-facing routes the extension and other agents call
// are open to any origin. Admin routes (policy writes, audit, login) get no
// Access-Control-Allow-Origin at all, so a browser only lets the console's own
// origin read them. The extension's background worker has host permissions and
// is not subject to CORS, so its admin popup keeps working.
const PUBLIC_CORS_ROUTES = [
    ['GET', '/api/policies'],
    ['POST', '/api/history'],
    ['POST', '/api/file'],
    ['GET', '/health']
];
function isPublicCorsRoute(method, urlPath) {
    const p = urlPath.replace(/\/+$/, '') || '/';
    return PUBLIC_CORS_ROUTES.some(([m, route]) => m === method && route === p);
}
app.use((req, res, next) => {
    const method = req.method === 'OPTIONS'
        ? String(req.get('access-control-request-method') || '').toUpperCase()
        : req.method === 'HEAD' ? 'GET' : req.method;
    if (isPublicCorsRoute(method, req.path)) {
        res.setHeader('Access-Control-Allow-Origin', '*');
        res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
        res.setHeader('Access-Control-Allow-Headers', 'Content-Type, X-AIDLP-Ingest-Token');
    }
    res.setHeader('Vary', 'Origin');
    if (req.method === 'OPTIONS') return res.sendStatus(204);
    next();
});

// True when the named policy is active AND set to block.
function policyBlocks(id) {
    const pol = POLICIES.find((p) => p.id === id);
    return !!pol && pol.status === 'active' && pol.action === 'block';
}

// --------------------------------------------------
// File storage
// --------------------------------------------------

// Uploads are held in memory only long enough to check the name, then
// dropped. The server does not keep or content-scan files: the local host
// (aidlp-sanitizer) is the file scanner, and it never sends bytes off the
// machine.
const MAX_UPLOAD_BYTES = 20 * 1024 * 1024;
const upload = multer({
    storage: multer.memoryStorage(),
    limits: {
        fileSize: MAX_UPLOAD_BYTES
    }
});

// multer reports an over-size upload as an error, which Express turned into a
// bare 500. Answer 413 with a reason the extension can show instead (K-1). Like
// any other upload the server did not check, it is never reported as clean.
function uploadSingle(field) {
    const handler = upload.single(field);
    return (req, res, next) => handler(req, res, (err) => {
        if (!err) return next();
        if (err instanceof multer.MulterError && err.code === 'LIMIT_FILE_SIZE') {
            const mb = MAX_UPLOAD_BYTES / (1024 * 1024);
            return res.status(413).json({
                success: false,
                danger: false,
                scanned: false,
                reason: 'too-large',
                message: `File is larger than the server's ${mb} MB limit`,
                scan: { danger: false, scanned: false, reason: 'too-large' }
            });
        }
        if (err instanceof multer.MulterError) {
            return res.status(400).json({ success: false, reason: 'bad-upload', message: err.message });
        }
        return next(err);
    });
}

// The server does no content scan, so this list is the only thing it checks
// before an upload reaches the page. It can't stay a single case-sensitive
// endsWith('exe'). Binaries, installers and Windows script hosts — formats with
// essentially no legitimate "please review this" use against an AI chat tool.
//
// The line drawn here is "runs when a Windows user double-clicks it" vs "is
// source text a human or an LLM reads".
const DEFAULT_BLOCKED_EXTENSIONS = [
    // Native binaries and libraries
    '.exe', '.com', '.scr', '.pif', '.cpl', '.dll', '.sys', '.drv', '.ocx',
    // Installers and packages
    '.msi', '.msp', '.mst', '.appx', '.application', '.gadget',
    '.jar', '.apk', '.dmg', '.pkg', '.deb', '.rpm',
    // Windows script hosts and shell payloads
    '.bat', '.cmd', '.ps1', '.psm1', '.vbs', '.vbe', '.wsf', '.wsh',
    '.hta', '.jse', '.lnk', '.reg', '.inf'
];

// NOT blocked by default: .js .ts .py .sh .rb .pl .sql and friends. Handing an
// assistant a source file to read is the POC's main use case, and none of these
// execute on a double-click. Override the whole set with AIDLP_BLOCKED_EXT
// (comma-separated) if your threat model wants them gone.

const BLOCKED_EXTENSIONS = new Set(
    (process.env.AIDLP_BLOCKED_EXT
        ? process.env.AIDLP_BLOCKED_EXT.split(',')
        : DEFAULT_BLOCKED_EXTENSIONS
    ).map((e) => e.trim().toLowerCase()).filter(Boolean)
        .map((e) => (e.startsWith('.') ? e : `.${e}`))
);

// Checked against the ORIGINAL name, not the saved path: the saved name is ours
// and could differ. Trailing dots and spaces are stripped first because Windows
// ignores them when resolving a file — "payload.exe " executes as payload.exe,
// but path.extname would otherwise report ".exe " and miss the match.
function blockedExtension(originalName) {
    const cleaned = String(originalName || '').replace(/[\s.]+$/, '');
    const ext = path.extname(cleaned).toLowerCase();
    return BLOCKED_EXTENSIONS.has(ext) ? ext : null;
}

// --------------------------------------------------
// FILE API
// --------------------------------------------------

app.post('/api/file', uploadSingle('file'), (req, res) => {
    if (!req.file) {
        return res.status(400).json({ success: false, message: 'File is required' });
    }

    // The blocked-type check is a detector of pol-malware. If an admin has
    // disabled that policy, the check still RUNS and still reports, it just
    // stops rejecting the upload. Enforcing regardless would make the toggle
    // cosmetic.
    const badExt = blockedExtension(req.file.originalname);
    if (badExt && policyBlocks('pol-malware')) {
        console.log(`Rejected ${req.file.originalname}: blocked extension ${badExt}`);
        return res.status(400).json({
            success: false,
            danger: true,
            reason: 'blocked-extension',
            policyId: 'pol-malware',
            message: `Files of type ${badExt} are not allowed`,
            scan: { danger: true, scanned: false, reason: 'blocked-extension' }
        });
    }
    if (badExt) {
        console.log(`Allowed ${req.file.originalname} despite extension ${badExt}: pol-malware is not blocking`);
    }

    // Nothing here reads the bytes, so the verdict is "not checked", never
    // "clean". The extension treats scanned=false as a failed scan and lets its
    // onUnscannable setting decide.
    const scan = { danger: false, scanned: false, reason: 'no-content-scan' };
    res.json({
        success: true,
        message: 'File name checked; contents not scanned',
        danger: false,
        scanned: false,
        scan,
        file: {
            originalName: req.file.originalname,
            size: req.file.size,
            mimeType: req.file.mimetype
        }
    });
});

// --------------------------------------------------
// POLICY API
// --------------------------------------------------
// The authoritative policy set. In Phase 1 the extension displays these
// read-only: the console shows what is being enforced, it does not decide it.
// `detectors` ties a policy to the pattern names the local host reports, which is
// how the extension maps a finding back to the policy that governed it.

const POLICIES = [
    {
        id: 'pol-payment-card', name: 'Payment card numbers',
        description: 'Credit and debit card numbers from any major scheme. Cards must never be shared with an external AI service.',
        category: 'Financial', status: 'active', action: 'block', override: 'never',
        detectors: ['CreditCard', 'Amex', 'Visa', 'Mastercard', 'Maestro', 'Discover', 'JCB', 'UnionPay', 'InstaPayment']
    },
    {
        id: 'pol-bank-account', name: 'Bank account identifiers',
        description: 'International account numbers (IBAN-style) that identify a bank account.',
        category: 'Financial', status: 'active', action: 'block', override: 'never',
        detectors: ['International A/C']
    },
    {
        // The on-device engine's pattern file has an IFSC detector the server
        // never had. A branch code is public routing information, so it is
        // flagged, not removed — but it must be governed by SOMETHING, or it
        // fails closed and gets stripped from every prompt that mentions one.
        id: 'pol-bank-routing', name: 'Bank branch codes',
        description: 'IFSC codes. Public routing information, flagged for awareness rather than removed.',
        category: 'Financial', status: 'active', action: 'warn', override: 'allow',
        detectors: ['IFSC']
    },
    {
        id: 'pol-national-id', name: 'National identity numbers',
        description: 'Aadhaar, passport and voter ID numbers. Government identifiers are blocked outright.',
        category: 'Identity', status: 'active', action: 'block', override: 'never',
        detectors: ['Aadhar', 'Passport', 'VoterID']
    },
    {
        id: 'pol-tax-id', name: 'Tax identifiers',
        description: 'PAN and GSTIN. Removed from the prompt so the rest of the question can still be asked.',
        category: 'Identity', status: 'active', action: 'redact', override: 'justify',
        detectors: ['PAN', 'GSTIN']
    },
    {
        id: 'pol-contact', name: 'Personal contact details',
        description: 'Email addresses, mobile numbers and UPI payment handles belonging to individuals.',
        category: 'Personal data', status: 'active', action: 'redact', override: 'justify',
        detectors: ['EMAIL', 'Mobile', 'UPI']
    },
    {
        id: 'pol-device', name: 'Device identifiers',
        description: 'IMEI numbers and MAC addresses, which identify a specific device.',
        category: 'Personal data', status: 'active', action: 'redact', override: 'justify',
        detectors: ['IMEI', 'MAC']
    },
    {
        id: 'pol-infra', name: 'Infrastructure addresses',
        description: 'IP addresses and vehicle registrations. Flagged for awareness rather than removed, as they are often legitimately part of a technical question.',
        category: 'Infrastructure', status: 'active', action: 'warn', override: 'allow',
        detectors: ['IPv4', 'IPv6', 'Vehicle']
    },
    {
        id: 'pol-malware', name: 'Malicious file upload',
        description: 'Files that fail the antivirus scan, or whose extension is executable.',
        category: 'Files', status: 'active', action: 'block', override: 'never',
        detectors: ['Infected file', 'Blocked file type']
    },
    {
        id: 'pol-pii-personal', name: 'Personal names, addresses & DOB (AI)',
        description: 'Names, street addresses, dates of birth and personal identifiers detected by the on-device LLM.',
        category: 'Personal data', status: 'active', action: 'replace', override: 'justify',
        detectors: ['PersonName', 'Address', 'DateOfBirth', 'OtherPII']
    },
    {
        id: 'pol-phi-medical', name: 'Protected health information (AI)',
        description: 'Diagnoses, prescriptions, dosages and clinical details.',
        category: 'Medical / PHI', status: 'active', action: 'block', override: 'justify',
        detectors: ['MedicalInfo']
    },
    {
        id: 'pol-secrets-creds', name: 'Credentials, passwords & secrets (AI)',
        description: 'Inline passwords, API keys, tokens, connection strings and private keys.',
        category: 'Engineering & Security', status: 'active', action: 'block', override: 'never',
        detectors: ['CredentialsAndSecrets']
    },
    {
        // Pattern detectors in the host's patterns.json: provider key formats
        // (AWS, GitHub, Stripe, OpenAI, ...), JWTs, private key blocks, and
        // passwords in key=value or connection-string form. They catch what
        // the AI policy above may miss when the model is unsure.
        id: 'pol-secrets-keys', name: 'API keys, tokens & private keys',
        description: 'Cloud and SaaS API keys, access tokens, JWTs, private key blocks and passwords written as password=... or in a connection string.',
        category: 'Engineering & Security', status: 'active', action: 'block', override: 'never',
        detectors: ['ApiKey', 'JWT', 'PrivateKey', 'Password']
    },
    {
        id: 'pol-source-code', name: 'Proprietary source code & SQL schemas (AI)',
        description: 'Internal source code snippets and database queries referencing private schemas.',
        category: 'Engineering & Security', status: 'active', action: 'block', override: 'justify',
        detectors: ['SourceCode']
    },
    {
        id: 'pol-internal-infra', name: 'Internal hostnames & cloud resources (AI)',
        description: 'Private FQDNs, intranet URLs, internal buckets, ARNs and server configs.',
        category: 'Infrastructure', status: 'active', action: 'replace', override: 'justify',
        detectors: ['InternalInfrastructure']
    },
    {
        id: 'pol-corp-finance', name: 'Confidential financial & payroll data (AI)',
        description: 'Bank accounts in prose, unpublished revenue/margins, deal valuations and salary/CTC figures.',
        category: 'Financial', status: 'active', action: 'block', override: 'justify',
        detectors: ['BankAccount', 'FinancialData']
    },
    {
        id: 'pol-corp-strategy', name: 'Corporate strategy, M&A & codenames (AI)',
        description: 'Project codenames, unannounced M&A targets, acquisition bids and unreleased roadmaps.',
        category: 'Corporate IP', status: 'active', action: 'block', override: 'justify',
        detectors: ['CorporateStrategy', 'Organization']
    },
    {
        id: 'pol-legal-contract', name: 'Legal & contractual clauses (AI)',
        description: 'Confidential contract terms, NDA obligations, litigation strategy and settlement figures.',
        category: 'Legal & Compliance', status: 'active', action: 'block', override: 'justify',
        detectors: ['LegalAndContractual']
    },
    {
        id: 'pol-sec-vuln', name: 'Unpatched vulnerabilities & incident data (AI)',
        description: 'Internal pen-test findings, unpatched vulnerability paths and active security incident details.',
        category: 'Engineering & Security', status: 'active', action: 'block', override: 'never',
        detectors: ['SecurityAndVulnerability']
    },
    {
        id: 'pol-loose-numeric', name: 'Loose numeric and code patterns',
        description: 'SWIFT/BIC codes, issuer identification numbers and postal codes. DISABLED: these patterns match ordinary words and digit runs (the SWIFT rule matches any eight-letter word), so enabling them redacts normal prose.',
        category: 'Under review', status: 'inactive', action: 'allow', override: 'allow',
        detectors: ['SWIFT', 'IIN', 'Postal']
    }
];

let POLICY_VERSION = 4;

// --- admin auth, overrides & custom policies -------------------------------
// POLICIES above is the shipped baseline. Admin edits are stored separately as
// a small id -> { status, action } patch and replayed over the baseline at
// boot, while custom admin-uploaded policies (including custom Ollama rules)
// are persisted in custom-policies.json.
const overridesFile = path.join(logDir, 'policy-overrides.json');
const customPoliciesFile = path.join(logDir, 'custom-policies.json');

// The admin console and the policy-write / audit APIs require an admin.
// Endpoint routes (GET /api/policies, POST /api/file, GET /health) stay
// public so agents can fetch policy. POST /api/history needs an ingest token
// (AIDLP_INGEST_TOKEN, below) or an admin.
//
// Fail closed: there is no built-in password. Until AIDLP_ADMIN_USER,
// AIDLP_ADMIN_PASS and AIDLP_SESSION_SECRET are all set, sign-in and every
// admin route answer 503.
const env = (name) => {
    const v = process.env[name];
    return typeof v === 'string' && v.trim() ? v : null;
};
const ADMIN_USER = env('AIDLP_ADMIN_USER') ? env('AIDLP_ADMIN_USER').trim() : null;
const ADMIN_PASS = env('AIDLP_ADMIN_PASS');
const ADMIN_SESSION_SECRET = env('AIDLP_SESSION_SECRET');
// Optional long-lived token for automation (CI, scripts). It is only ever
// accepted in the x-aidlp-admin-token header, never as a sign-in password.
const ADMIN_API_TOKEN = env('AIDLP_ADMIN_TOKEN');
const ADMIN_CONFIGURED = Boolean(ADMIN_USER && ADMIN_PASS && ADMIN_SESSION_SECRET);
// Shared key(s) the extension sends in X-AIDLP-Ingest-Token when it records an
// audit event. Comma-separated, so a new key can be rolled out before the old
// one is removed. It can only add events to the log: it cannot read, export or
// clear it, and it is not an admin credential. Fail closed: with no key set,
// POST /api/history answers 503 for everyone but an admin.
const INGEST_TOKENS = (env('AIDLP_INGEST_TOKEN') || '')
    .split(',').map((t) => t.trim()).filter((t) => t.length > 0);
const INGEST_TOKEN_MIN_LENGTH = 16;
if (!INGEST_TOKENS.length) {
    console.warn('Audit ingest DISABLED: set AIDLP_INGEST_TOKEN. POST /api/history answers 503 until then.');
} else if (INGEST_TOKENS.some((t) => t.length < INGEST_TOKEN_MIN_LENGTH)) {
    console.warn(`An AIDLP_INGEST_TOKEN value is shorter than ${INGEST_TOKEN_MIN_LENGTH} characters; use a long random value (openssl rand -hex 24).`);
}
const ADMIN_SESSION_TTL_MS = Math.max(60e3, Number(process.env.AIDLP_SESSION_TTL_MS) || 12 * 60 * 60 * 1000);
const SESSION_COOKIE = 'aidlp_admin_session';
const LOGIN_MAX_ATTEMPTS = Math.max(1, Number(process.env.AIDLP_LOGIN_MAX_ATTEMPTS) || 5);
const LOGIN_WINDOW_MS = Math.max(1000, Number(process.env.AIDLP_LOGIN_WINDOW_MS) || 15 * 60 * 1000);

if (!ADMIN_CONFIGURED) {
    const missing = ['AIDLP_ADMIN_USER', 'AIDLP_ADMIN_PASS', 'AIDLP_SESSION_SECRET'].filter((n) => !env(n));
    console.warn(`Admin sign-in DISABLED: set ${missing.join(', ')}. Admin routes answer 503 until then.`);
} else {
    if (ADMIN_SESSION_SECRET.length < 32) {
        console.warn('AIDLP_SESSION_SECRET is shorter than 32 characters; use a long random value (openssl rand -hex 32).');
    }
    if (ADMIN_SESSION_SECRET === ADMIN_PASS) {
        console.warn('AIDLP_SESSION_SECRET must not equal AIDLP_ADMIN_PASS; use a separate random value.');
    }
}

function base64UrlEncode(value) {
    return Buffer.from(value).toString('base64')
        .replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
}

// Constant-time string comparison. Hashing first gives equal-length buffers,
// so neither the content nor the length of the secret leaks through timing.
function safeEqual(a, b) {
    const ha = crypto.createHash('sha256').update(String(a)).digest();
    const hb = crypto.createHash('sha256').update(String(b)).digest();
    return crypto.timingSafeEqual(ha, hb);
}

// Server-side logout: revoked session ids until they would have expired.
// In memory plus a best-effort file in logDir, so a restart keeps them.
const revokedFile = path.join(logDir, 'revoked-sessions.json');
const revokedSessions = new Map(); // jti -> exp (ms)
try {
    const saved = JSON.parse(fs.readFileSync(revokedFile, 'utf8'));
    for (const [jti, exp] of Object.entries(saved || {})) if (Number(exp) > Date.now()) revokedSessions.set(jti, Number(exp));
} catch (_) { /* none yet */ }
function pruneRevoked() {
    const now = Date.now();
    for (const [jti, exp] of revokedSessions) if (exp <= now) revokedSessions.delete(jti);
}
function revokeSession(session) {
    pruneRevoked();
    revokedSessions.set(session.jti, session.exp);
    try {
        fs.writeFileSync(revokedFile, JSON.stringify(Object.fromEntries(revokedSessions)));
    } catch (err) {
        console.warn(`Could not persist revoked sessions: ${err.message}`);
    }
}

function readAdminSession(token) {
    if (!ADMIN_CONFIGURED || typeof token !== 'string' || token.length > 2048) return null;
    const parts = token.split('.');
    if (parts.length !== 2 || parts.some((part) => !/^[A-Za-z0-9_-]+$/.test(part))) return null;

    const expected = crypto.createHmac('sha256', ADMIN_SESSION_SECRET).update(parts[0]).digest();
    const supplied = Buffer.from(parts[1].replace(/-/g, '+').replace(/_/g, '/'), 'base64');
    if (supplied.length !== expected.length || !crypto.timingSafeEqual(supplied, expected)) return null;

    try {
        const encodedPayload = parts[0].replace(/-/g, '+').replace(/_/g, '/');
        const payload = JSON.parse(Buffer.from(encodedPayload, 'base64').toString('utf8'));
        const now = Date.now();
        if (typeof payload.sub !== 'string' || typeof payload.jti !== 'string' ||
            !Number.isSafeInteger(payload.iat) || !Number.isSafeInteger(payload.exp)) return null;
        if (payload.exp <= now || payload.iat > now + 60e3) return null;
        if (revokedSessions.has(payload.jti)) return null;
        // A session for a renamed admin is no longer valid.
        if (payload.sub !== ADMIN_USER) return null;
        return { user: payload.sub, iat: payload.iat, exp: payload.exp, jti: payload.jti };
    } catch (err) {
        return null;
    }
}

function createAdminSession(user) {
    const iat = Date.now();
    const session = { sub: user, iat, exp: iat + ADMIN_SESSION_TTL_MS, jti: crypto.randomBytes(16).toString('hex') };
    const payload = base64UrlEncode(JSON.stringify(session));
    const signature = base64UrlEncode(crypto.createHmac('sha256', ADMIN_SESSION_SECRET).update(payload).digest());
    return { token: `${payload}.${signature}`, session };
}

function parseCookies(req) {
    const out = {};
    for (const part of String(req.get('cookie') || '').split(';')) {
        const i = part.indexOf('=');
        if (i === -1) continue;
        const k = part.slice(0, i).trim();
        if (!k || Object.prototype.hasOwnProperty.call(out, k)) continue;
        try { out[k] = decodeURIComponent(part.slice(i + 1).trim()); } catch (_) { /* bad escape */ }
    }
    return out;
}

// Secure everywhere except plain-HTTP local development and tests.
function cookieIsSecure(req) {
    return req.secure || process.env.VERCEL === '1' || process.env.NODE_ENV === 'production' ||
        String(req.get('x-forwarded-proto') || '').split(',')[0].trim() === 'https';
}

function sessionCookie(req, value, maxAgeSec) {
    return [
        `${SESSION_COOKIE}=${value}`, 'Path=/', 'HttpOnly', 'SameSite=Strict', `Max-Age=${maxAgeSec}`,
        ...(cookieIsSecure(req) ? ['Secure'] : [])
    ].join('; ');
}

function hostOf(value) {
    try { return new URL(value).host; } catch (_) { return null; }
}

// CSRF for cookie sessions: a state-changing request must come from a page on
// this same origin. SameSite=Strict already stops cross-site cookie sends;
// this is the second layer (and covers same-site, different-origin hosts).
// The host is compared rather than the full origin because a TLS-terminating
// proxy may rewrite the scheme the server sees.
function isSameOrigin(req) {
    const supplied = req.get('origin') || req.get('referer');
    if (!supplied || supplied === 'null') return false;
    const host = req.get('host');
    const h = hostOf(supplied);
    return Boolean(host && h && h === host);
}

function notConfigured(res) {
    return res.status(503).json({
        success: false,
        message: 'Admin sign-in is not configured on this server (set AIDLP_ADMIN_USER, AIDLP_ADMIN_PASS and AIDLP_SESSION_SECRET).',
        adminTokenRequired: true
    });
}

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

// Resolves the caller's admin identity: { user, via, session? } or null.
function adminFromRequest(req) {
    const header = req.get('x-aidlp-admin-token');
    if (header) {
        if (ADMIN_API_TOKEN && safeEqual(header, ADMIN_API_TOKEN)) return { user: ADMIN_USER || 'admin', via: 'api-token' };
        const s = readAdminSession(header);
        return s ? { user: s.user, via: 'header', session: s } : null;
    }
    const cookie = parseCookies(req)[SESSION_COOKIE];
    if (cookie) {
        const s = readAdminSession(cookie);
        return s ? { user: s.user, via: 'cookie', session: s } : null;
    }
    return null;
}

// Admin routes: a session cookie (with a same-origin check on mutations) or an
// x-aidlp-admin-token header (the extension popup, scripts).
function requireAdmin(req, res, next) {
    if (!ADMIN_CONFIGURED && !ADMIN_API_TOKEN) return notConfigured(res);
    const admin = adminFromRequest(req);
    if (!admin) {
        return res.status(401).json({ success: false, message: 'Admin sign-in required', adminTokenRequired: true });
    }
    if (admin.via === 'cookie' && !SAFE_METHODS.has(req.method) && !isSameOrigin(req)) {
        return res.status(403).json({ success: false, message: 'Cross-origin request refused', adminTokenRequired: true });
    }
    req.admin = admin;
    next();
}

// Per-IP failed sign-in limiter: LOGIN_MAX_ATTEMPTS failures per LOGIN_WINDOW_MS.
const loginFailures = new Map(); // ip -> { count, resetAt }
function loginBlockedFor(ip) {
    const rec = loginFailures.get(ip);
    if (!rec) return 0;
    if (rec.resetAt <= Date.now()) { loginFailures.delete(ip); return 0; }
    return rec.count >= LOGIN_MAX_ATTEMPTS ? rec.resetAt - Date.now() : 0;
}
function noteLoginFailure(ip) {
    const now = Date.now();
    let rec = loginFailures.get(ip);
    if (!rec || rec.resetAt <= now) rec = { count: 0, resetAt: now + LOGIN_WINDOW_MS };
    rec.count++;
    loginFailures.set(ip, rec);
    if (loginFailures.size > 10000) {
        for (const [k, v] of loginFailures) if (v.resetAt <= now) loginFailures.delete(k);
    }
}

const EDITABLE_STATUS = new Set(['active', 'inactive']);
const EDITABLE_ACTION = new Set(['allow', 'warn', 'redact', 'replace', 'block']);
// Whether a USER may keep an original the policy masked or blocked:
//   never — final; justify — with a typed reason; allow — one click.
// The extension enforces it and records every use in history.
const EDITABLE_OVERRIDE = new Set(['never', 'justify', 'allow']);

// Snapshot taken before any override or custom policy is replayed, so "differs
// from baseline" stays answerable for the life of the process.
const POLICY_BASELINE = new Map(POLICIES.map((p) => [p.id, { status: p.status, action: p.action, override: p.override }]));

// Detectors the on-device LLM reports (the extension's built-in Gemma schema).
// A policy built on any of them is an "AI rule" in the console.
const BUILTIN_LLM_DETECTORS = new Set([
    'PersonName', 'Address', 'Organization', 'DateOfBirth', 'BankAccount', 'MedicalInfo', 'OtherPII',
    'CredentialsAndSecrets', 'SourceCode', 'InternalInfrastructure', 'FinancialData',
    'CorporateStrategy', 'LegalAndContractual', 'SecurityAndVulnerability'
]);

function policyKind(p) {
    if (p.custom) return 'custom';
    if (p.llmPrompt || (p.detectors || []).some((d) => BUILTIN_LLM_DETECTORS.has(d))) return 'ai';
    return 'pattern';
}

// Who changed each policy, when, and in which version; plus when the version
// last moved. Kept apart from the policy objects so the shipped baseline and
// custom-policies.json stay plain definitions.
const policyMetaFile = path.join(logDir, 'policy-meta.json');
const policyMeta = new Map();
let versionUpdatedAt = null;

function loadPolicyMeta() {
    try {
        if (!fs.existsSync(policyMetaFile)) return;
        const saved = JSON.parse(fs.readFileSync(policyMetaFile, 'utf8')) || {};
        for (const [id, m] of Object.entries(saved.meta || {})) {
            if (m && typeof m === 'object') policyMeta.set(id, m);
        }
        if (typeof saved.versionUpdatedAt === 'string') versionUpdatedAt = saved.versionUpdatedAt;
    } catch (err) {
        console.warn('Could not read policy metadata:', err.message);
    }
}

// Synchronous: the file is small, and a shutdown right after a write must not
// lose who made it.
function savePolicyMeta() {
    try {
        fs.writeFileSync(policyMetaFile, JSON.stringify({ versionUpdatedAt, meta: Object.fromEntries(policyMeta) }, null, 2));
    } catch (err) {
        console.error('Failed to persist policy metadata:', err.message);
    }
}

// The admin a change is recorded against: the signed-in user requireAdmin
// resolved for this request.
function actorOf(req) {
    return (req.admin && req.admin.user) || ADMIN_USER || 'admin';
}

// Bump the version and stamp the policies a write touched.
function recordChange(req, ids, { removed = [] } = {}) {
    POLICY_VERSION++;
    versionUpdatedAt = new Date().toISOString();
    const by = actorOf(req);
    for (const id of ids) {
        policyMeta.set(id, { updatedAt: versionUpdatedAt, updatedBy: by, updatedInVersion: POLICY_VERSION });
    }
    for (const id of removed) policyMeta.delete(id);
    savePolicyMeta();
}

// The shape the API returns: the stored policy plus derived fields.
function decoratePolicy(p) {
    const base = POLICY_BASELINE.get(p.id);
    const out = { ...p, kind: policyKind(p) };
    if (base && !p.custom) {
        out.defaults = { ...base };
        out.modified = p.status !== base.status || p.action !== base.action || p.override !== base.override;
    } else {
        out.modified = false;
    }
    const m = policyMeta.get(p.id);
    if (m) Object.assign(out, { updatedAt: m.updatedAt, updatedBy: m.updatedBy, updatedInVersion: m.updatedInVersion });
    return out;
}

function normaliseExamples(raw) {
    if (!Array.isArray(raw)) return [];
    const out = [];
    for (const item of raw) {
        if (!item || typeof item !== 'object') continue;
        const text = String(item.text || item.prompt || '').trim().slice(0, 400);
        const value = String(item.value || item.entity || '').trim().slice(0, 200);
        if (text && value) out.push({ text, value });
    }
    return out.slice(0, 10);
}

function normaliseCustomPolicy(raw) {
    if (!raw || typeof raw !== 'object') return null;
    const rawDetectors = Array.isArray(raw.detectors)
        ? raw.detectors
        : (typeof raw.detector === 'string' ? [raw.detector]
            : (typeof raw.detectors === 'string' ? raw.detectors.split(',') : []));
    const detectors = [...new Set(rawDetectors.map((d) => String(d || '').trim()).filter(Boolean))];
    const name = String(raw.name || (detectors[0] ? `${detectors[0]} (AI)` : '')).trim();
    if (!name || !detectors.length) return null;

    const slug = (raw.id ? String(raw.id).trim() : '') ||
        `pol-custom-${detectors[0].toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || crypto.randomBytes(3).toString('hex')}`;
    const action = EDITABLE_ACTION.has(raw.action) ? raw.action : 'block';
    const status = EDITABLE_STATUS.has(raw.status) ? raw.status : 'active';
    const override = EDITABLE_OVERRIDE.has(raw.override) ? raw.override : 'justify';
    const placeholderRaw = raw.placeholder ? String(raw.placeholder).trim().toUpperCase().replace(/[^A-Z0-9_]+/g, '_') : '';
    const llmPrompt = String(raw.llmPrompt || raw.extractionRule || raw.rule || raw.prompt || '').trim();
    const llmExamples = normaliseExamples(raw.llmExamples || raw.examples);

    const pol = {
        id: slug,
        name: name.slice(0, 120),
        description: String(raw.description || llmPrompt || 'Admin-configured Ollama restriction policy').slice(0, 500),
        category: String(raw.category || 'Custom AI Rules').trim().slice(0, 60) || 'Custom AI Rules',
        status,
        action,
        override,
        detectors,
        custom: true
    };
    if (placeholderRaw) pol.placeholder = placeholderRaw;
    if (llmPrompt) pol.llmPrompt = llmPrompt;
    if (llmExamples.length) pol.llmExamples = llmExamples;
    return pol;
}

function parseTextPolicyRules(text, defaultAction, errors = []) {
    const out = [];
    let lineNo = 0;
    const fallbackAction = EDITABLE_ACTION.has(defaultAction) ? defaultAction : 'block';
    for (const rawLine of String(text || '').split(/\r?\n/)) {
        lineNo++;
        const line = rawLine.trim();
        if (!line || line.startsWith('#') || line.startsWith('//')) continue;
        let parts;
        if (line.includes('|')) {
            parts = line.split('|').map((s) => s.trim());
            const detector = parts[0];
            if (!detector) { errors.push({ line: lineNo, message: 'Missing detector name before "|"' }); continue; }
            const maybeAct = (parts[1] || '').toLowerCase();
            const hasAction = EDITABLE_ACTION.has(maybeAct);
            const action = hasAction ? maybeAct : fallbackAction;
            const prompt = hasAction ? (parts[2] || '') : (parts[1] || '');
            const placeholder = hasAction ? (parts[3] || '') : (parts[2] || '');
            out.push({
                name: `${detector} (Custom AI)`,
                detectors: [detector],
                action,
                placeholder: placeholder || undefined,
                llmPrompt: prompt || `Extract confidential ${detector} mentions verbatim.`,
                description: prompt || `Custom Ollama restriction for ${detector}`
            });
        } else if (line.includes(':')) {
            const idx = line.indexOf(':');
            const detector = line.slice(0, idx).trim();
            const prompt = line.slice(idx + 1).trim();
            if (!detector || !prompt) { errors.push({ line: lineNo, message: 'Expected "Detector: instruction"' }); continue; }
            out.push({
                name: `${detector} (Custom AI)`,
                detectors: [detector],
                action: fallbackAction,
                llmPrompt: prompt,
                description: prompt
            });
        } else {
            errors.push({ line: lineNo, message: 'Expected "Detector | action | instruction" or "Detector: instruction"' });
        }
    }
    return out;
}

function upsertPolicy(raw) {
    const clean = normaliseCustomPolicy(raw);
    if (!clean) return null;
    const existing = POLICIES.find((p) => p.id === clean.id);
    if (existing) {
        if (!existing.custom && POLICY_BASELINE.has(existing.id)) {
            return null;
        }
        Object.assign(existing, clean);
        return existing;
    }
    POLICIES.push(clean);
    return clean;
}

function loadCustomPolicies() {
    try {
        if (!fs.existsSync(customPoliciesFile)) return;
        const saved = JSON.parse(fs.readFileSync(customPoliciesFile, 'utf8')) || {};
        const list = Array.isArray(saved.policies) ? saved.policies : [];
        let loaded = 0;
        for (const item of list) {
            if (upsertPolicy(item)) loaded++;
        }
        if (Number.isInteger(saved.version) && saved.version > POLICY_VERSION) {
            POLICY_VERSION = saved.version;
        }
        if (loaded) console.log(`Loaded ${loaded} custom policy definition(s)`);
    } catch (err) {
        console.warn('Could not read custom policies file:', err.message);
    }
}

function saveCustomPolicies() {
    const custom = POLICIES.filter((p) => p.custom);
    // Synchronous so a shutdown straight after an admin write cannot drop or
    // truncate the file (admin writes are rare; the file is small).
    try {
        fs.writeFileSync(customPoliciesFile,
            JSON.stringify({ version: POLICY_VERSION, savedAt: new Date().toISOString(), policies: custom }, null, 2));
    } catch (err) {
        console.error('Failed to persist custom policies:', err.message);
    }
}

function loadOverrides() {
    try {
        if (!fs.existsSync(overridesFile)) return;
        const saved = JSON.parse(fs.readFileSync(overridesFile, 'utf8')) || {};
        let applied = 0;
        for (const pol of POLICIES) {
            const o = saved.overrides && saved.overrides[pol.id];
            if (!o) continue;
            let touched = false;
            if (EDITABLE_STATUS.has(o.status) && o.status !== pol.status) { pol.status = o.status; touched = true; }
            if (EDITABLE_ACTION.has(o.action) && o.action !== pol.action) { pol.action = o.action; touched = true; }
            if (EDITABLE_OVERRIDE.has(o.override) && o.override !== pol.override) { pol.override = o.override; touched = true; }
            if (touched) applied++;
        }
        if (Number.isInteger(saved.version) && saved.version > POLICY_VERSION) {
            POLICY_VERSION = saved.version;
        }
        if (applied) console.log(`Applied ${applied} saved policy override(s), now at v${POLICY_VERSION}`);
    } catch (err) {
        console.warn('Could not read policy overrides, using shipped defaults:', err.message);
    }
}

function saveOverrides() {
    // Only what differs from the baseline, so the file stays a small diff and a
    // later change to the shipped policy set is inherited rather than masked by
    // a stale copy of its own defaults.
    const overrides = {};
    for (const pol of POLICIES) {
        const base = POLICY_BASELINE.get(pol.id);
        if (!base) continue;
        const diff = {};
        if (pol.status !== base.status) diff.status = pol.status;
        if (pol.action !== base.action) diff.action = pol.action;
        if (pol.override !== base.override) diff.override = pol.override;
        if (Object.keys(diff).length) overrides[pol.id] = diff;
    }
    try {
        fs.writeFileSync(overridesFile,
            JSON.stringify({ version: POLICY_VERSION, savedAt: new Date().toISOString(), overrides }, null, 2));
    } catch (err) {
        console.error('Failed to persist policy overrides:', err.message);
    }
}

loadCustomPolicies();
loadOverrides();
loadPolicyMeta();

// ---- Admin Authentication Endpoints ---------------------------------------
app.post('/api/admin/login', (req, res) => {
    if (!ADMIN_CONFIGURED) return notConfigured(res);
    // A web page on another origin may not sign a browser in (login CSRF).
    // Browser extensions (chrome-extension://, moz-extension://) and non-browser
    // clients (no Origin) are allowed.
    const origin = req.get('origin');
    if (origin && /^https?:/i.test(origin) && hostOf(origin) !== req.get('host')) {
        return res.status(403).json({ success: false, message: 'Cross-origin sign-in refused' });
    }

    const ip = req.ip || (req.socket && req.socket.remoteAddress) || 'unknown';
    const waitMs = loginBlockedFor(ip);
    if (waitMs > 0) {
        res.setHeader('Retry-After', String(Math.max(1, Math.ceil(waitMs / 1000))));
        return res.status(429).json({ success: false, message: 'Too many sign-in attempts. Try again later.' });
    }

    const { username, password } = req.body || {};
    const user = typeof username === 'string' ? username.trim() : '';
    const pass = typeof password === 'string' ? password : '';
    // Both comparisons always run, so a wrong username takes as long as a
    // wrong password.
    const userOk = safeEqual(user, ADMIN_USER);
    const passOk = safeEqual(pass, ADMIN_PASS);
    if (!user || !pass || !userOk || !passOk) {
        noteLoginFailure(ip);
        return res.status(401).json({ success: false, message: 'Invalid username or password' });
    }

    loginFailures.delete(ip);
    const { token, session } = createAdminSession(ADMIN_USER);
    res.setHeader('Set-Cookie', sessionCookie(req, token, Math.floor(ADMIN_SESSION_TTL_MS / 1000)));
    res.setHeader('Cache-Control', 'no-store');
    res.json({
        success: true,
        // For the extension popup, which sends it back as x-aidlp-admin-token.
        // The console relies on the HttpOnly cookie and does not keep it.
        token,
        user: ADMIN_USER,
        expiresAt: new Date(session.exp).toISOString(),
        adminTokenRequired: true
    });
});

app.get('/api/admin/verify', (req, res) => {
    const admin = (ADMIN_CONFIGURED || ADMIN_API_TOKEN) ? adminFromRequest(req) : null;
    res.setHeader('Cache-Control', 'no-store');
    res.json({
        success: true,
        authenticated: Boolean(admin),
        user: admin ? admin.user : null,
        expiresAt: admin && admin.session ? new Date(admin.session.exp).toISOString() : null,
        configured: ADMIN_CONFIGURED,
        adminTokenRequired: true
    });
});

app.post('/api/admin/logout', (req, res) => {
    const viaCookie = !req.get('x-aidlp-admin-token') && Boolean(parseCookies(req)[SESSION_COOKIE]);
    if (viaCookie && !isSameOrigin(req)) {
        return res.status(403).json({ success: false, message: 'Cross-origin request refused' });
    }
    const admin = ADMIN_CONFIGURED ? adminFromRequest(req) : null;
    // Real logout: the session id is denylisted until it would have expired,
    // so a copied token or cookie stops working too.
    if (admin && admin.session) revokeSession(admin.session);
    res.setHeader('Set-Cookie', sessionCookie(req, '', 0));
    res.setHeader('Cache-Control', 'no-store');
    res.json({ success: true, revoked: Boolean(admin && admin.session) });
});


// The admin console: static files under public/admin/, no build step. A strict
// CSP (no inline script or style, same-origin only) because this page holds an
// admin token and renders server data.
const CONSOLE_CSP = [
    "default-src 'self'", "script-src 'self'", "style-src 'self'", "img-src 'self' data:",
    "font-src 'self'", "connect-src 'self'", "object-src 'none'", "base-uri 'none'",
    "form-action 'self'", "frame-ancestors 'none'"
].join('; ');
function consoleHeaders(req, res, next) {
    res.setHeader('Content-Security-Policy', CONSOLE_CSP);
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    next();
}
const serveConsole = express.static(path.join(__dirname, 'public', 'admin'), {
    index: 'index.html',
    setHeaders(res, file) {
        // The shell must never be cached; the modules it loads are revalidated.
        res.setHeader('Cache-Control', file.endsWith('.html') ? 'no-store' : 'no-cache');
    }
});
app.use('/admin', consoleHeaders, serveConsole);
app.get('/', (req, res) => res.redirect('/admin/'));
// Old addresses of the console.
app.get(['/dashboard', '/console', '/console/'], (req, res) => res.redirect(301, '/admin/'));

// What an endpoint needs to enforce a policy. Everything else on a policy
// (who changed it and when, its shipped defaults) is console bookkeeping and
// only goes to a signed-in admin.
const ENDPOINT_POLICY_FIELDS = [
    'id', 'name', 'description', 'category', 'status', 'action', 'override',
    'detectors', 'custom', 'placeholder', 'llmPrompt', 'llmExamples'
];
function endpointPolicy(p) {
    const out = {};
    for (const k of ENDPOINT_POLICY_FIELDS) if (p[k] !== undefined) out[k] = p[k];
    return out;
}

app.get('/api/policies', (req, res) => {
    const body = {
        success: true,
        version: POLICY_VERSION,
        generatedAt: new Date().toISOString(),
        adminTokenRequired: true
    };
    if (adminFromRequest(req)) {
        body.versionUpdatedAt = versionUpdatedAt;
        body.policies = POLICIES.map(decoratePolicy);
    } else {
        body.policies = POLICIES.map(endpointPolicy);
    }
    res.json(body);
});

// Create one custom policy (including Ollama extraction rules).
app.post('/api/policies', requireAdmin, (req, res) => {
    const pol = upsertPolicy(req.body);
    if (!pol) {
        return res.status(400).json({
            success: false,
            message: 'Policy requires a name and at least one detector (cannot overwrite a built-in id)'
        });
    }
    recordChange(req, [pol.id]);
    saveCustomPolicies();
    console.log(`Policy ${pol.id} created/updated by admin (now v${POLICY_VERSION})`);
    res.json({ success: true, version: POLICY_VERSION, policy: decoratePolicy(pol) });
});

// Turn an upload body (JSON array, { policies }, or { text }) into rule
// definitions, collecting a message for every entry that cannot be used.
function parsePolicyPack(body) {
    const errors = [];
    let list = [];
    let source = 'json';
    if (Array.isArray(body)) {
        list = body;
    } else if (body && Array.isArray(body.policies)) {
        list = body.policies;
    } else if (body && typeof body.text === 'string') {
        source = 'text';
        list = parseTextPolicyRules(body.text, body.defaultAction, errors);
    }
    const rules = [];
    list.forEach((item, index) => {
        const clean = normaliseCustomPolicy(item);
        const where = source === 'json' ? { index } : {};
        if (!clean) {
            errors.push({ ...where, message: 'Needs a name and at least one detector' });
            return;
        }
        const existing = POLICIES.find((p) => p.id === clean.id);
        if (existing && !existing.custom) {
            errors.push({ ...where, message: `"${clean.id}" is a built-in policy id and cannot be replaced` });
            return;
        }
        rules.push({ raw: item, clean, willUpdate: Boolean(existing) });
    });
    return { rules, errors, empty: !list.length && !errors.length };
}

const PACK_SHAPE_MESSAGE = 'Send { policies: [...] }, a JSON array, or { text: "Detector | action | prompt" }';

// Dry run of an upload: what would be imported, nothing is saved.
app.post('/api/policies/validate', requireAdmin, (req, res) => {
    const { rules, errors, empty } = parsePolicyPack(req.body);
    if (empty) return res.status(400).json({ success: false, message: PACK_SHAPE_MESSAGE, rules: [], errors: [] });
    res.json({
        success: true,
        rules: rules.map(({ clean, willUpdate }) => ({
            id: clean.id, name: clean.name, detectors: clean.detectors, action: clean.action,
            override: clean.override, status: clean.status, kind: policyKind(clean),
            placeholder: clean.placeholder || null, willUpdate
        })),
        errors
    });
});

// Upload a JSON policy pack or line-delimited text rules.
app.post('/api/policies/upload', requireAdmin, (req, res) => {
    const { rules, errors, empty } = parsePolicyPack(req.body);
    if (empty) return res.status(400).json({ success: false, message: PACK_SHAPE_MESSAGE });

    const imported = [];
    for (const { raw } of rules) {
        const pol = upsertPolicy(raw);
        if (pol) imported.push(pol);
    }
    if (!imported.length) {
        return res.status(400).json({ success: false, message: 'No valid policy definitions found in upload', errors });
    }

    recordChange(req, imported.map((p) => p.id));
    saveCustomPolicies();
    console.log(`Admin uploaded ${imported.length} policy definition(s) (now v${POLICY_VERSION})`);
    res.json({
        success: true, version: POLICY_VERSION, imported: imported.length,
        errors, policies: POLICIES.map(decoratePolicy)
    });
});

// Delete a custom policy definition.
app.delete('/api/policies/:id', requireAdmin, (req, res) => {
    const idx = POLICIES.findIndex((p) => p.id === req.params.id);
    if (idx === -1) {
        return res.status(404).json({ success: false, message: `No policy with id ${req.params.id}` });
    }
    if (!POLICIES[idx].custom) {
        return res.status(400).json({ success: false, message: 'Built-in policies cannot be deleted; disable them instead' });
    }
    const [removed] = POLICIES.splice(idx, 1);
    recordChange(req, [], { removed: [removed.id] });
    saveCustomPolicies();
    console.log(`Custom policy ${removed.id} deleted by admin (now v${POLICY_VERSION})`);
    res.json({ success: true, version: POLICY_VERSION, deletedId: removed.id });
});

// Enable/disable a policy (and optionally change its action, override, or custom prompt fields).
//
// The version bumps on every accepted write so a client can tell its cached set
// is stale. Responds with the full updated policy rather than an ack, so the
// console renders server truth instead of assuming its optimistic edit stuck.
app.patch('/api/policies/:id', requireAdmin, (req, res) => {
    const pol = POLICIES.find((p) => p.id === req.params.id);
    if (!pol) {
        return res.status(404).json({ success: false, message: `No policy with id ${req.params.id}` });
    }

    const { status, action, override, name, description, category, detectors, placeholder, llmPrompt, llmExamples } = req.body || {};
    const hasMetaEdit = [name, description, category, detectors, placeholder, llmPrompt, llmExamples].some((v) => v !== undefined);

    if (status === undefined && action === undefined && override === undefined && !hasMetaEdit) {
        return res.status(400).json({ success: false, message: 'Nothing to update: send status, action and/or override' });
    }
    if (override !== undefined && !EDITABLE_OVERRIDE.has(override)) {
        return res.status(400).json({ success: false, message: `override must be one of: ${[...EDITABLE_OVERRIDE].join(', ')}` });
    }
    if (status !== undefined && !EDITABLE_STATUS.has(status)) {
        return res.status(400).json({ success: false, message: `status must be one of: ${[...EDITABLE_STATUS].join(', ')}` });
    }
    if (action !== undefined && !EDITABLE_ACTION.has(action)) {
        return res.status(400).json({ success: false, message: `action must be one of: ${[...EDITABLE_ACTION].join(', ')}` });
    }

    const before = JSON.stringify({
        status: pol.status, action: pol.action, override: pol.override,
        name: pol.name, description: pol.description, category: pol.category,
        detectors: pol.detectors, placeholder: pol.placeholder, llmPrompt: pol.llmPrompt, llmExamples: pol.llmExamples
    });
    const prevLog = { status: pol.status, action: pol.action, override: pol.override };
    if (status !== undefined) pol.status = status;
    if (action !== undefined) pol.action = action;
    if (override !== undefined) pol.override = override;
    if (name !== undefined && String(name).trim()) pol.name = String(name).trim().slice(0, 120);
    if (description !== undefined) pol.description = String(description).slice(0, 500);
    if (category !== undefined && String(category).trim()) pol.category = String(category).trim().slice(0, 60);
    if (Array.isArray(detectors) && detectors.length) {
        pol.detectors = [...new Set(detectors.map((d) => String(d || '').trim()).filter(Boolean))];
    }
    if (placeholder !== undefined) {
        const ph = String(placeholder || '').trim().toUpperCase().replace(/[^A-Z0-9_]+/g, '_');
        if (ph) pol.placeholder = ph; else delete pol.placeholder;
    }
    if (llmPrompt !== undefined) {
        const pr = String(llmPrompt || '').trim();
        if (pr) pol.llmPrompt = pr; else delete pol.llmPrompt;
    }
    if (llmExamples !== undefined) {
        const ex = normaliseExamples(llmExamples);
        if (ex.length) pol.llmExamples = ex; else delete pol.llmExamples;
    }

    const after = JSON.stringify({
        status: pol.status, action: pol.action, override: pol.override,
        name: pol.name, description: pol.description, category: pol.category,
        detectors: pol.detectors, placeholder: pol.placeholder, llmPrompt: pol.llmPrompt, llmExamples: pol.llmExamples
    });
    const changed = before !== after;
    if (changed) {
        recordChange(req, [pol.id]);
        // Enforcement reads this map, so it must be rebuilt here — otherwise the
        // write persists and the version bumps while scans carry on using the
        // old decision until the next restart.
        if (pol.custom) saveCustomPolicies();
        else saveOverrides();
        console.log(
            `Policy ${pol.id} updated: ` +
            `status ${prevLog.status}->${pol.status}, action ${prevLog.action}->${pol.action}, ` +
            `override ${prevLog.override}->${pol.override} ` +
            `(now v${POLICY_VERSION})`
        );
    }

    res.json({ success: true, version: POLICY_VERSION, changed, policy: decoratePolicy(pol) });
});

// Put a built-in policy back to its shipped status, action and override.
app.post('/api/policies/:id/reset', requireAdmin, (req, res) => {
    const pol = POLICIES.find((p) => p.id === req.params.id);
    if (!pol) {
        return res.status(404).json({ success: false, message: `No policy with id ${req.params.id}` });
    }
    const base = POLICY_BASELINE.get(pol.id);
    if (pol.custom || !base) {
        return res.status(400).json({ success: false, message: 'Only built-in policies have defaults to reset to' });
    }
    const changed = pol.status !== base.status || pol.action !== base.action || pol.override !== base.override;
    if (changed) {
        Object.assign(pol, base);
        recordChange(req, [pol.id]);
        saveOverrides();
        console.log(`Policy ${pol.id} reset to defaults (now v${POLICY_VERSION})`);
    }
    res.json({ success: true, version: POLICY_VERSION, changed, policy: decoratePolicy(pol) });
});

// --------------------------------------------------
// HISTORY API
// --------------------------------------------------
// Action history, so a user sees what was done to their prompts beyond the
// current tab. Deliberately stores WHAT was found (category + count) and never
// the matched values — a log of every card number detected would recreate the
// leak this exists to prevent.
//
// Endpoints POST events with the shared ingest token (AIDLP_INGEST_TOKEN); an
// admin may POST too. Anyone else is refused, so the log cannot be filled
// with forged events from the internet. Reading, exporting and
// clearing the shared log is an admin action: the log says which policies
// people bypass and why, and one user's "clear history" must not wipe
// everyone's audit trail.

const historyFile = path.join(logDir, 'history.json');
const HISTORY_MAX = Math.max(100, parseInt(process.env.AIDLP_HISTORY_MAX, 10) || 10000);
const HISTORY_SAVE_DELAY_MS = 1000;
let history = [];

try {
    if (fs.existsSync(historyFile)) {
        const raw = JSON.parse(fs.readFileSync(historyFile, 'utf8')) || [];
        history = (Array.isArray(raw) ? raw : []).map(historyQuery.normaliseStored).filter(Boolean).slice(0, HISTORY_MAX);
    }
} catch (err) {
    console.warn('Could not read history file, starting empty:', err.message);
}

// Rewriting a 10k-entry file on every event is wasteful; batch writes to at
// most one per second and flush synchronously on shutdown.
let historySaveTimer = null;
function writeHistoryNow() {
    if (historySaveTimer) { clearTimeout(historySaveTimer); historySaveTimer = null; }
    try {
        fs.writeFileSync(historyFile, JSON.stringify(history));
    } catch (err) {
        console.error('Failed to persist history:', err.message);
    }
}
function saveHistory() {
    if (historySaveTimer) return;
    historySaveTimer = setTimeout(() => {
        historySaveTimer = null;
        fs.writeFile(historyFile, JSON.stringify(history), (err) => {
            if (err) console.error('Failed to persist history:', err.message);
        });
    }, HISTORY_SAVE_DELAY_MS);
}
for (const sig of ['SIGINT', 'SIGTERM']) {
    process.once(sig, () => {
        if (historySaveTimer) writeHistoryNow();
        process.exit(0);
    });
}

app.get('/api/history', requireAdmin, (req, res) => {
    const result = historyQuery.queryHistory(history, req.query);
    res.json({ success: true, ...result });
});

app.get('/api/history/export.csv', requireAdmin, (req, res) => {
    const rows = historyQuery.exportRows(history, req.query);
    const date = new Date().toISOString().slice(0, 10);
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="aidlp-audit-${date}.csv"`);
    res.send(historyQuery.toCsv(rows));
});

app.get('/api/stats', requireAdmin, (req, res) => {
    res.json({ success: true, ...historyQuery.computeStats(history, req.query.window) });
});

function ingestAllowed(req) {
    const key = req.get('x-aidlp-ingest-token');
    if (key && INGEST_TOKENS.some((t) => safeEqual(key, t))) return true;
    // An admin signed in on the extension or a script with the admin token.
    // Cookies are not accepted here: this route is open to any origin.
    const header = req.get('x-aidlp-admin-token');
    return Boolean(header && adminFromRequest(req));
}

app.post('/api/history', (req, res) => {
    if (!ingestAllowed(req)) {
        if (!INGEST_TOKENS.length) {
            return res.status(503).json({
                success: false,
                message: 'Audit ingest is not configured on this server (set AIDLP_INGEST_TOKEN).',
                ingestTokenRequired: true
            });
        }
        return res.status(401).json({ success: false, message: 'Ingest token required', ingestTokenRequired: true });
    }
    const e = req.body || {};

    if (!e.type) {
        return res.status(400).json({ success: false, message: 'type is required' });
    }

    // Whitelist the fields we store: never trust the client to decide that the
    // matched values are safe to keep. Override reasons are the user's own
    // words, capped; the value itself is never accepted.
    const entry = historyQuery.sanitiseEntry(e);

    history.unshift(entry);
    if (history.length > HISTORY_MAX) history.length = HISTORY_MAX;
    saveHistory();

    res.json({ success: true, entry });
});

app.delete('/api/history', requireAdmin, (req, res) => {
    const cleared = history.length;
    history = [];
    writeHistoryNow();
    console.log(`Audit history cleared by ${actorOf(req)} (${cleared} entries)`);
    res.json({ success: true, cleared });
});

// --------------------------------------------------
app.get('/health', (req, res) => {
    res.json({
        status: 'OK',
        timestamp: new Date().toISOString(),
        // The server checks file names only. `available: false` tells the
        // extension's popup that uploads sent here are not content-scanned.
        scanner: { available: false, reason: 'no-content-scan' },
        blockedExtensions: [...BLOCKED_EXTENSIONS]
    });
});

app.listen(PORT, HOST, () => {
    console.log(`AI DLP API listening on ${HOST}:${PORT}`);
    console.log(`  logs:    ${logDir}`);

    // Print the LAN addresses, so the value to put in the extension's
    // API_BASE_URL is on screen rather than guessed at.
    if (HOST === '0.0.0.0') {
        for (const [name, addrs] of Object.entries(os.networkInterfaces())) {
            for (const a of addrs || []) {
                if (a.family === 'IPv4' && !a.internal) {
                    console.log(`  reachable at http://${a.address}:${PORT}  (${name})`);
                }
            }
        }
    }

    console.log(
        `File uploads: name check only (${BLOCKED_EXTENSIONS.size} blocked types); ` +
        'contents are scanned by the local host, not here'
    );
});