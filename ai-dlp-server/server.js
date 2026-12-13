const express = require('express');
const multer = require('multer');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');   // deterministic 'replace' tokens
const { spawn } = require('child_process');
const fsPromises = fs.promises;  // add this at the top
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
const uploadDir = process.env.AIDLP_UPLOAD_DIR || path.join(dataDir, 'uploads');
const logDir = process.env.AIDLP_LOG_DIR || path.join(dataDir, 'logs');

fs.mkdirSync(uploadDir, { recursive: true });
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
        res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
    }
    res.setHeader('Vary', 'Origin');
    if (req.method === 'OPTIONS') return res.sendStatus(204);
    next();
});

// ----- Regex patterns for sensitive data -----
const PATTERNS_FILE = process.env.AIDLP_PATTERNS_FILE ||
    require.resolve('./patterns.json');

// Detectors live in patterns.json so they can be tuned without touching code —
// add a pattern, restart, done.
//
// A failure here is FATAL on purpose. If the file is missing or unparseable the
// alternative is an API that starts cleanly, detects nothing, and reports every
// prompt as safe: a DLP tool that has silently stopped doing its job is worse
// than one that visibly refuses to start.
//
// Note that these are ordinary JS regexes from a config file, so a careless
// nested quantifier can hang the scan thread on a crafted input. Treat
// patterns.json as trusted operator config, not user input.
const PATTERN_META = {};      // name -> { placeholder }

function loadPatterns() {
    let raw;
    try {
        raw = JSON.parse(fs.readFileSync(PATTERNS_FILE, 'utf8'));
    } catch (err) {
        console.error(`FATAL: cannot read patterns from ${PATTERNS_FILE}`);
        console.error(`  ${err.message}`);
        console.error('  Detection cannot run without it. Fix the file and restart.');
        process.exit(1);
    }

    const defs = raw && raw.patterns;
    if (!defs || typeof defs !== 'object' || !Object.keys(defs).length) {
        console.error(`FATAL: ${PATTERNS_FILE} contains no "patterns" object.`);
        process.exit(1);
    }

    const compiled = {};
    let skipped = 0;

    for (const [name, def] of Object.entries(defs)) {
        const source = typeof def === 'string' ? def : def && def.regex;
        if (!source) { console.warn(`  pattern "${name}" has no regex — skipped`); skipped++; continue; }
        try {
            // One bad regex should cost you that detector, not every detector.
            compiled[name] = new RegExp(source, (def && def.flags) || '');
            PATTERN_META[name] = {
                placeholder: (def && def.placeholder) || name.toUpperCase().replace(/[^A-Z0-9]+/g, '_')
            };
        } catch (err) {
            console.warn(`  pattern "${name}" is not a valid regex (${err.message}) — skipped`);
            skipped++;
        }
    }

    if (!Object.keys(compiled).length) {
        console.error(`FATAL: no usable patterns in ${PATTERNS_FILE}.`);
        process.exit(1);
    }

    console.log(
        `Loaded ${Object.keys(compiled).length} detector pattern(s) from ${path.basename(PATTERNS_FILE)}` +
        (skipped ? ` (${skipped} skipped)` : '')
    );
    return compiled;
}

const PATTERNS = loadPatterns();

// What a matched span is replaced with. '' = drop it entirely.
// Set to something like '[REDACTED]' if you'd rather mark the hole than hide it.
const REDACTION = '';

// Global variants of the patterns above, compiled once. The originals are
// non-global (test() only tells us "is there a hit"); to *remove* the sensitive
// spans we need every match with its offsets.
const GLOBAL_PATTERNS = Object.entries(PATTERNS).map(([name, re]) => [
    name,
    new RegExp(re.source, re.flags.includes('g') ? re.flags : re.flags + 'g')
]);

// Every hit of every pattern, sorted by position (widest first on a tie).
function findMatches(text) {
    const matches = [];

    for (const [name, re] of GLOBAL_PATTERNS) {
        re.lastIndex = 0;
        let m;
        while ((m = re.exec(text)) !== null) {
            if (m[0].length === 0) {
                re.lastIndex++;   // zero-length hit would loop forever
                continue;
            }
            matches.push({
                pattern: name,
                value: m[0],
                start: m.index,
                end: m.index + m[0].length
            });
        }
    }

    return matches.sort((a, b) => a.start - b.start || b.end - a.end);
}

// Different patterns often overlap on the same digits (e.g. CreditCard + Visa).
// Collapse them into single contiguous spans so we cut each region exactly once.
function mergeMatches(matches) {
    const merged = [];

    for (const m of matches) {
        const last = merged[merged.length - 1];

        if (last && m.start <= last.end) {
            last.end = Math.max(last.end, m.end);
            if (!last.patterns.includes(m.pattern)) last.patterns.push(m.pattern);
        } else {
            merged.push({ start: m.start, end: m.end, patterns: [m.pattern] });
        }
    }

    return merged;
}

// Remove only the matched spans — everything else is returned untouched.
// --------------------------------------------------
// Policy-aware enforcement
// --------------------------------------------------
//
// The detectors run unconditionally; the POLICY decides what happens to what
// they find. Without this the scan endpoints enforced on their own and a
// disabled policy changed nothing but the label in the console — the whole
// point of the toggle is that turning a policy off stops it acting.
//
// Populated from POLICIES at boot and rebuilt on every accepted PATCH, so a
// change takes effect on the very next scan rather than at the next restart.
let detectorIndex = new Map();

function indexDetectors() {
    detectorIndex = new Map();
    for (const pol of POLICIES) {
        for (const d of pol.detectors || []) {
            detectorIndex.set(String(d).toLowerCase(), pol);
        }
    }
}

const REMOVING_ACTIONS = new Set(['block', 'redact', 'replace']);

// Stand-in values for the 'replace' action.
//
// Deterministic: the same input always yields the same token, so an email
// mentioned three times in one prompt becomes the same placeholder each time
// and the model can still tell that they refer to one person. A random token
// per occurrence would destroy that.
//
// The salt matters. A bare 6-hex digest of an email address is trivially
// reversible by anyone with a candidate list — they just hash the list and
// compare. AIDLP_HASH_SALT makes the mapping specific to this deployment.
// Without one the tokens are obfuscation, not anonymisation.
const HASH_SALT = process.env.AIDLP_HASH_SALT || '';

if (!HASH_SALT) {
    console.warn(
        "No AIDLP_HASH_SALT set — 'replace' tokens are reversible by dictionary attack. " +
        'Set one (any long random string, kept stable) if the placeholders leave your network.'
    );
}

function placeholderFor(patternName, value) {
    const label = (PATTERN_META[patternName] && PATTERN_META[patternName].placeholder) ||
        String(patternName).toUpperCase().replace(/[^A-Z0-9]+/g, '_');

    const digest = crypto.createHash('sha256')
        .update(HASH_SALT + '\u0000' + String(value))
        .digest('hex')
        .slice(0, 6)
        .toUpperCase();

    return `[${label}_${digest}]`;
}

// What should happen to one detector hit:
//   'remove'  — an active policy wants the value gone entirely
//   'replace' — swap it for a stable stand-in, keeping the sentence readable
//   'warn'    — an active policy flags it but leaves the text alone
//   'ignore'  — the policy is inactive, or its action is 'allow'
//
// A detector with NO governing policy fails closed and is removed. An unmapped
// detector is a configuration gap, and leaking the value it matched is a worse
// outcome than an over-redaction someone will notice and report.
function dispositionFor(detector) {
    const policy = detectorIndex.get(String(detector).toLowerCase()) || null;
    if (!policy) return { disposition: 'remove', policy: null };
    if (policy.status !== 'active') return { disposition: 'ignore', policy };
    if (policy.action === 'warn') return { disposition: 'warn', policy };
    if (policy.action === 'replace') return { disposition: 'replace', policy };
    if (REMOVING_ACTIONS.has(policy.action)) return { disposition: 'remove', policy };
    return { disposition: 'ignore', policy };   // 'allow', or anything unrecognised
}

// True when the named policy is active AND set to block.
function policyBlocks(id) {
    const pol = POLICIES.find((p) => p.id === id);
    return !!pol && pol.status === 'active' && pol.action === 'block';
}

function redactText(text) {
    const found = findMatches(text);

    // Split by what policy says, before anything is cut out of the text.
    const toRemove = [];
    const toReplace = [];
    const toWarn = [];
    const ignored = [];

    for (const m of found) {
        const { disposition, policy } = dispositionFor(m.pattern);
        m.policyId = policy ? policy.id : null;
        m.policyName = policy ? policy.name : null;
        m.action = policy ? policy.action : 'redact';

        if (disposition === 'remove') { toRemove.push(m); }
        else if (disposition === 'replace') {
            m.replacement = placeholderFor(m.pattern, m.value);
            toReplace.push(m);
        }
        else if (disposition === 'warn') toWarn.push(m);
        else ignored.push(m);
    }

    // Both dispositions edit the same string, so they are merged and applied in
    // one left-to-right pass. Doing them in two passes risks the second pass
    // matching inside a token the first one just inserted.
    //
    // MUST be sorted by start: mergeMatches only compares each match against
    // the previous one, so unsorted input silently swallows spans into whatever
    // came before them. Concatenating the two buckets breaks that order even
    // though findMatches returns sorted results.
    const acting = [...toRemove, ...toReplace].sort((a, b) => a.start - b.start || a.end - b.end);
    const spans = mergeMatches(acting);

    // A span can be the merge of several overlapping matches, so it needs its
    // own verdict. Removal wins over replacement: if any part of the span is
    // something policy wants gone, keeping a readable stand-in for it would
    // leak the very thing that was supposed to disappear.
    const removeStarts = new Set(toRemove.map((m) => m.start));
    const replaceByStart = new Map(toReplace.map((m) => [m.start, m.replacement]));

    function verdictFor(span) {
        let swap;
        for (const m of acting) {
            if (m.start >= span.end) break;          // sorted, so nothing further overlaps
            if (m.end <= span.start) continue;
            if (removeStarts.has(m.start)) return undefined;      // removal wins outright
            if (swap === undefined) swap = replaceByStart.get(m.start);
        }
        return swap;
    }

    let sanitizedText = '';
    let cursor = 0;
    const removedValues = [];
    const replacements = [];

    for (const s of spans) {
        const value = text.slice(s.start, s.end);
        const swap = verdictFor(s);

        if (swap !== undefined) {
            if (!replacements.some((r) => r.value === value)) {
                replacements.push({ value, with: swap });
            }
        } else if (!removedValues.includes(value)) {
            removedValues.push(value);
        }

        sanitizedText += text.slice(cursor, s.start) + (swap !== undefined ? swap : REDACTION);
        cursor = s.end;
    }

    sanitizedText += text.slice(cursor);

    return {
        sanitizedText,
        removedValues,          // exact substrings the extension must strip from the composer
        replacements,           // [{ value, with }] — substitute, don't delete
        matches: toRemove,      // only what policy actually acted on
        replaced: toReplace,
        warnings: toWarn,       // flagged for the user, deliberately left in the text
        ignored,                // matched a detector governed by an inactive/allow policy
        matchedPatterns: [...new Set(acting.map((m) => m.pattern))]
    };
}

// --------------------------------------------------
// File storage
// --------------------------------------------------

const storage = multer.diskStorage({
    destination: (req, file, cb) => {
        cb(null, uploadDir);
    },

    filename: (req, file, cb) => {
        const safeName = path.basename(file.originalname);
        const uniqueName = `${Date.now()}-${safeName}`;

        cb(null, uniqueName);
    }
});

const upload = multer({
    storage,
    limits: {
        fileSize: 20 * 1024 * 1024
    }
});

// Which scanner to use. clamdscan talks to a resident clamd that already holds
// the signatures in memory; clamscan reloads roughly 300 MB of signatures from
// disk on EVERY invocation, which takes tens of seconds. On a per-upload path
// with a 30s timeout that is not a slow path, it is a broken one — so clamd is
// strongly preferred and the startup banner says so when it is missing.
//
//   AIDLP_SCAN_MODE=auto      prefer clamdscan, fall back to clamscan (default)
//   AIDLP_SCAN_MODE=clamd     clamdscan only; do not fall back
//   AIDLP_SCAN_MODE=clamscan  force the slow one-shot scanner
//   AIDLP_SCAN_MODE=off       skip AV entirely (extension blocklist still applies)
const SCAN_MODE = (process.env.AIDLP_SCAN_MODE || 'auto').toLowerCase();

// On Windows ClamAV is NOT on PATH by default, and a user-scope env var only
// reaches processes started AFTER it was set — so don't rely on the environment
// alone: probe the usual install locations too. CLAMSCAN_PATH still wins.
function findBinary(baseName) {
    const exeName = process.platform === 'win32' ? `${baseName}.exe` : baseName;

    const candidates = [
        process.env.LOCALAPPDATA && path.join(process.env.LOCALAPPDATA, 'ClamAV', exeName),
        `C:\\Program Files\\ClamAV\\${exeName}`,
        `C:\\Program Files (x86)\\ClamAV\\${exeName}`,
        `C:\\ClamAV\\${exeName}`
    ].filter(Boolean);

    for (const candidate of candidates) {
        if (fs.existsSync(candidate)) return { path: candidate, via: 'auto-detected', found: true };
    }

    // Walk PATH rather than assume. An earlier version treated "PATH lookup" as
    // never-usable, which mislabelled every POSIX box that DOES have the binary
    // installed — the startup banner warned about a scanner that was working.
    const dirs = (process.env.PATH || '').split(path.delimiter).filter(Boolean);
    for (const dir of dirs) {
        const candidate = path.join(dir, exeName);
        if (fs.existsSync(candidate)) return { path: candidate, via: 'PATH', found: true };
    }

    return { path: exeName, via: 'PATH', found: false };
}

function resolveScanner() {
    if (SCAN_MODE === 'off') {
        return { path: null, via: 'disabled', found: false, kind: 'none' };
    }

    // An explicit path wins, but we still need to know WHICH tool it is — the
    // two take different arguments.
    if (process.env.CLAMSCAN_PATH) {
        const p = process.env.CLAMSCAN_PATH;
        return {
            path: p,
            via: 'CLAMSCAN_PATH',
            found: fs.existsSync(p),
            kind: /clamdscan/i.test(path.basename(p)) ? 'clamd' : 'clamscan'
        };
    }

    if (SCAN_MODE === 'auto' || SCAN_MODE === 'clamd') {
        const d = findBinary('clamdscan');
        if (d.found) return { ...d, kind: 'clamd' };
        if (SCAN_MODE === 'clamd') return { ...d, kind: 'clamd' };   // no silent downgrade
    }

    return { ...findBinary('clamscan'), kind: 'clamscan' };
}

const scanner = resolveScanner();
const CLAMSCAN_PATH = scanner.path;

// Resolved once at boot. Flipped to false the first time a spawn proves the
// binary is unusable, so a box with no scanner pays for at most one doomed
// spawn instead of one per upload.
let scannerAvailable = scanner.found;

// No scanner on this box (dev machines, CI): let the upload through with a loud
// warning so the POC still runs. Flip to true for fail-closed behaviour.
const FAIL_CLOSED_WHEN_SCANNER_MISSING = false;

// clamscan spends most of this budget loading signatures before it looks at the
// file at all, so it gets a much larger allowance than clamd, which answers in
// milliseconds once it is warm.
const SCAN_TIMEOUT_MS = Number(process.env.AIDLP_SCAN_TIMEOUT_MS) ||
    (scanner.kind === 'clamd' ? 30 * 1000 : 120 * 1000);

// clamdscan hands clamd a path by default, which means the DAEMON must be able
// to read it — on Windows clamd runs as LocalSystem and the uploads directory
// often sits somewhere it cannot reach, which surfaces as a confusing "lstat()
// failed" rather than a permission error. --stream sends the bytes over the
// socket instead and sidesteps the whole question. Set AIDLP_CLAMD_STREAM=0 to
// pass paths instead once you have confirmed clamd can read the uploads dir.
const CLAMD_STREAM = process.env.AIDLP_CLAMD_STREAM !== '0';

function scanArgsFor(filePath) {
    if (scanner.kind === 'clamd') {
        const args = ['--no-summary'];
        if (CLAMD_STREAM) args.push('--stream');
        return [...args, filePath];
    }
    return ['--stdout', filePath];
}

// When no AV is present this list is the ONLY thing standing between a
// malicious upload and the page, so it can't stay a single case-sensitive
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

// ClamAV reports an unopenable file as "Can't open file <path>: <errno>". On
// Windows, 225 (ERROR_VIRUS_INFECTED) and 226 (ERROR_VIRUS_DELETED) mean the
// OS's on-access antivirus refused the open because the file is infected.
function osAvBlocked(clamOutput) {
    return /Can't open file .*:\s*22[56]\b/i.test(clamOutput);
}

// Helper: scan file with ClamAV (clamscan command).
// Always resolves to { danger, scanned, reason } — never rejects, so a missing
// or wedged scanner degrades the upload instead of taking the server down.
function scanFile(filePath) {
    return new Promise((resolve) => {
        let settled = false;
        let timer = null;

        const done = (result) => {
            if (settled) return;
            settled = true;
            if (timer) clearTimeout(timer);
            resolve(result);
        };

        const unavailable = (reason) => done({
            danger: FAIL_CLOSED_WHEN_SCANNER_MISSING,
            scanned: false,
            reason
        });

        // Known-absent scanner: answer straight away. No spawn, no ENOENT, and
        // no repeat of the same warning line on every upload.
        //
        // The reason distinguishes "an operator turned this off" from "it is
        // supposed to be here and isn't" — an audit reading `scanned: false`
        // needs to know which of those it is looking at.
        if (!scannerAvailable) {
            return unavailable(SCAN_MODE === 'off' ? 'scanning-disabled' : 'clamscan-not-installed');
        }

        let clam;
        try {
            clam = spawn(CLAMSCAN_PATH, scanArgsFor(filePath));
        } catch (err) {
            // Synchronous throw, e.g. EACCES on a bad CLAMSCAN_PATH
            console.warn(`ClamAV could not be started: ${err.code || err.message}`);
            return unavailable(err.code || 'spawn-failed');
        }

        timer = setTimeout(() => {
            console.warn(`ClamAV timed out after ${SCAN_TIMEOUT_MS}ms — killing it`);
            clam.kill();
            unavailable('scan-timeout');
        }, SCAN_TIMEOUT_MS);

        let output = '';
        let errOutput = '';
        clam.stdout.on('data', (data) => { output += data.toString(); });
        clam.stderr.on('data', (data) => {
            const text = data.toString();
            errOutput += text;
            console.error('ClamAV stderr:', text.trim());
        });

        // REQUIRED: without this listener a missing binary emits an unhandled
        // 'error' event (spawn clamscan ENOENT) that crashes the whole process,
        // and the promise above would never settle.
        clam.on('error', (err) => {
            if (settled) return;

            if (err.code === 'ENOENT') {
                console.warn(
                    `ClamAV not found ("${CLAMSCAN_PATH}") — skipping virus scan. ` +
                    `Install ClamAV and/or set CLAMSCAN_PATH to enable it. ` +
                    `Further uploads will skip the scan without retrying.`
                );
                scannerAvailable = false;   // don't re-probe a binary that isn't there
                return unavailable('clamscan-not-installed');
            }
            console.warn(`ClamAV failed to run: ${err.message}`);
            unavailable(err.code || 'spawn-error');
        });

        clam.on('close', (code) => {
            // On Windows a failed spawn emits 'error' AND then 'close' carrying the
            // errno as the exit code (-4058 for ENOENT) — already reported, drop it.
            if (settled) return;

            // clamscan exit codes: 0 = clean, 1 = virus found, 2 = scan error.
            // Anything else (or null, i.e. killed by a signal) is not a verdict.
            if (code !== 0 && code !== 1) {
                // On Windows, Defender (or another on-access AV) can block the
                // file the moment multer writes it. ClamAV then cannot open it
                // and exits 2 with "Can't open file <path>: 225" — Win32
                // ERROR_VIRUS_INFECTED (226 is ERROR_VIRUS_DELETED). That is not
                // "unscanned": the OS's own scanner has already said the file is
                // infected, so report it as dangerous instead of letting it
                // through as an unchecked upload.
                if (process.platform === 'win32' && osAvBlocked(errOutput + output)) {
                    console.warn('ClamAV could not open the file: Windows blocked it as infected');
                    return done({ danger: true, scanned: true, reason: 'blocked-by-os-av' });
                }
                console.warn(`ClamAV exited with ${code} — treating as unscanned`);
                return unavailable('clamscan-error');
            }

            // Exit code is authoritative. Do NOT substring-test for "infected":
            // clamscan's summary always prints "Infected files: 0", so a plain
            // includes('infected') flags every clean file as a virus.
            const infectedCount = /Infected files:\s*([1-9]\d*)/i.test(output);
            const danger = code === 1 || infectedCount;

            done({ danger, scanned: true, reason: danger ? 'virus-found' : 'clean' });
        });
    });
}

// --------------------------------------------------
// TEXT API
// --------------------------------------------------

// /api/text takes raw prompt text over the network. The extension no longer
// calls it (prompts are scanned on the machine by the native host), so on a
// hosted deployment it is switched off entirely, and elsewhere it is an admin
// diagnostic behind requireAdmin. requireAdmin is a hoisted function declared
// with the admin auth code further down.
app.post('/api/text', (req, res, next) => {
    if (process.env.VERCEL === '1') {
        return res.status(404).json({ success: false, message: '/api/text is disabled on hosted deployments' });
    }
    next();
}, (req, res, next) => requireAdmin(req, res, next), (req, res) => {
    const { tool, text } = req.body;

    if (!text) {
        return res.status(400).json({
            success: false,
            message: 'Text is required'
        });
    }

    // ----- Scan, then let policy decide what actually gets cut -----
    const { sanitizedText, removedValues, replacements, matches, replaced,
            warnings, ignored, matchedPatterns } = redactText(text);
    const danger = matches.length > 0 || replaced.length > 0;

    // Log the text (even if dangerous, for audit)
    const logEntry = [
        '----------------------------------------',
        `Timestamp: ${new Date().toISOString()}`,
        `Tool: ${tool || 'unknown'}`,
        `Danger: ${danger}`,
        matchedPatterns.length ? `Matched patterns: ${matchedPatterns.join(', ')}` : '',
        matches.length ? `Removed: ${matches.map((m) => `${m.pattern}="${m.value}"`).join(', ')}` : '',
        // The mapping is logged so an incident can be traced from a placeholder
        // seen in a prompt back to the value it stood for.
        replaced.length ? `Replaced: ${replaced.map((m) => `${m.pattern}="${m.value}" -> ${m.replacement}`).join(', ')}` : '',
        warnings.length ? `Warned: ${warnings.map((m) => m.pattern).join(', ')}` : '',
        // Recorded so an audit can tell "nothing matched" apart from "something
        // matched but a disabled policy let it through" — the second is a
        // deliberate operator decision and needs to be visible.
        ignored.length
            ? `Allowed by policy: ${ignored.map((m) => `${m.pattern} (${m.policyId || 'unmapped'})`).join(', ')}`
            : '',
        `Text:`,
        text,
        danger ? `Sanitized:\n${sanitizedText}` : ''
    ].filter(Boolean).join('\n') + '\n';

    const logFile = path.join(logDir, 'text.log');
    fs.appendFile(logFile, logEntry, (err) => {
        if (err) {
            console.error('Failed to write log:', err);
            return res.status(500).json({
                success: false,
                message: 'Failed to save text'
            });
        }

        console.log(
            `Text saved: ${text.length} chars, danger=${danger}, ` +
            `removed=${matches.length} span(s), replaced=${replaced.length}, warned=${warnings.length}, allowed-by-policy=${ignored.length}`
        );

        res.json({
            success: true,
            message: danger
                ? (matches.length ? 'Sensitive data found and removed' : 'Sensitive data found and replaced')
                : 'Text saved',
            danger,
            matchedPatterns: matchedPatterns.length ? matchedPatterns : undefined,
            // The extension strips exactly these substrings from the composer,
            // so text the user typed after the scan started is preserved.
            removedValues,
            // Substitutions, kept separate from removals: the extension has to
            // swap these in rather than delete them, and a client that doesn't
            // understand the field simply won't act on them, instead of
            // deleting text it was meant to rewrite.
            replacements,
            matches: [...matches, ...replaced].map((m) => ({
                pattern: m.pattern, value: m.value, start: m.start, end: m.end,
                policyId: m.policyId, policyName: m.policyName, action: m.action,
                replacement: m.replacement            // undefined unless action is 'replace'
            })),
            // Flagged but deliberately left in place ('warn' policies).
            warnings: warnings.map((m) => ({
                pattern: m.pattern, policyId: m.policyId, policyName: m.policyName
            })),
            // Detectors that fired but whose policy is inactive or set to allow.
            // Returned so the console can show that a disabled policy is the
            // reason something went through, rather than appearing to miss it.
            allowedByPolicy: ignored.map((m) => ({
                pattern: m.pattern, policyId: m.policyId, policyName: m.policyName
            })),
            sanitizedText
        });
    });
});

// --------------------------------------------------
// FILE API
// --------------------------------------------------

app.post('/api/file', upload.single('file'), async (req, res) => {
    if (!req.file) {
        return res.status(400).json({ success: false, message: 'File is required' });
    }

    console.log(`File saved: ${req.file.originalname} -> ${req.file.filename}`);

    try {
        const filePath = path.join(req.file.destination, req.file.filename);

        // Both file checks below are detectors of pol-malware. If an admin has
        // disabled that policy, the checks still RUN and still report — they
        // just stop rejecting the upload. Enforcing regardless would make the
        // toggle cosmetic.
        const enforcing = policyBlocks('pol-malware');

        // Cheap check first — no point scanning bytes we'll reject on name.
        const badExt = blockedExtension(req.file.originalname);
        if (badExt) {
            if (enforcing) {
                console.log(`Rejected ${req.file.originalname}: blocked extension ${badExt}`);
                await fsPromises.unlink(filePath).catch(() => {});
                return res.status(400).json({
                    success: false,
                    danger: true,
                    reason: 'blocked-extension',
                    policyId: 'pol-malware',
                    message: `Files of type ${badExt} are not allowed`,
                    scan: { danger: true, scanned: false, reason: 'blocked-extension' }
                });
            }
            console.log(
                `Allowed ${req.file.originalname} despite extension ${badExt}: ` +
                `pol-malware is not blocking`
            );
        }

        const scan = await scanFile(filePath);

        console.log(
            `Scan result for ${req.file.filename}: ` +
            `scanned=${scan.scanned}, danger=${scan.danger}, reason=${scan.reason}`
        );

        if (scan.danger && enforcing) {
            // Remove the dangerous file using promise-based unlink
            await fsPromises.unlink(filePath).catch(() => {});
            return res.status(400).json({
                success: false,
                danger: true,
                reason: scan.reason,
                policyId: 'pol-malware',
                message: 'File contains a virus or is dangerous',
                scan
            });
        }

        // An infected file that policy says not to block is still not something
        // to keep sitting in the uploads directory.
        if (scan.danger && !enforcing) {
            await fsPromises.unlink(filePath).catch(() => {});
            console.warn(
                `${req.file.originalname} is dangerous (${scan.reason}) but pol-malware ` +
                `is not blocking — allowed through, file discarded`
            );
        }

        // File is safe – return success
        res.json({
            success: true,
            message: 'File saved',
            danger: false,
            // scanned=false means the verdict is "not checked", not "clean".
            // Lifted to the top level so a client can't miss it by only reading
            // `danger`, which is what the extension used to do.
            scanned: scan.scanned,
            scan,
            file: {
                originalName: req.file.originalname,
                savedName: req.file.filename,
                size: req.file.size,
                mimeType: req.file.mimetype
            }
        });
    } catch (error) {
        console.error('File scan error:', error);
        res.status(500).json({ success: false, message: 'Internal error during scan' });
    }
});

// --------------------------------------------------
// POLICY API
// --------------------------------------------------
// The authoritative policy set. In Phase 1 the extension displays these
// read-only: the console shows what is being enforced, it does not decide it.
// `detectors` ties a policy to the pattern names /api/text reports, which is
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
// Endpoint routes (GET /api/policies, POST /api/history, POST /api/file,
// GET /health) stay public so agents can fetch policy and report events.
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
indexDetectors();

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

app.get('/api/policies', (req, res) => {
    res.json({
        success: true,
        version: POLICY_VERSION,
        generatedAt: new Date().toISOString(),
        versionUpdatedAt,
        adminTokenRequired: true,
        policies: POLICIES.map(decoratePolicy)
    });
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
    indexDetectors();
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
    indexDetectors();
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
    indexDetectors();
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
        indexDetectors();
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
        indexDetectors();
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
// Endpoints may POST events without signing in. Reading, exporting and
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

app.post('/api/history', (req, res) => {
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
        // So "is the scanner actually up?" is answerable without uploading
        // a file and reading the logs.
        scanner: {
            available: scannerAvailable,
            path: CLAMSCAN_PATH,
            via: scanner.via,
            kind: scanner.kind,
            mode: SCAN_MODE,
            failClosed: FAIL_CLOSED_WHEN_SCANNER_MISSING
        },
        blockedExtensions: [...BLOCKED_EXTENSIONS]
    });
});

app.listen(PORT, HOST, () => {
    console.log(`AI DLP API listening on ${HOST}:${PORT}`);
    console.log(`  uploads: ${uploadDir}`);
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

    // Surface the scanner situation at startup instead of on the first upload.
    if (SCAN_MODE === 'off') {
        console.warn('Virus scanning: DISABLED (AIDLP_SCAN_MODE=off) — extension blocklist still applies');
    } else if (scannerAvailable) {
        console.log(`Virus scanning: ${CLAMSCAN_PATH} (${scanner.via}, ${scanner.kind})`);
        if (scanner.kind === 'clamd') {
            console.log(`  via the clamd daemon${CLAMD_STREAM ? ' (--stream)' : ' (path hand-off)'}, timeout ${SCAN_TIMEOUT_MS}ms`);
        } else {
            // Worth shouting about: clamscan reloads the whole signature set on
            // every single upload, which is tens of seconds each time. It works,
            // but it is not something to leave running in front of users.
            console.warn(
                `  WARNING: this is the one-shot scanner. It reloads ~300MB of signatures ` +
                `on EVERY upload (tens of seconds each). Install and start the clamd ` +
                `service and this will pick up clamdscan automatically. Timeout raised ` +
                `to ${SCAN_TIMEOUT_MS}ms to compensate.`
            );
        }
    } else {
        console.warn(
            `Virus scanning: ${scanner.kind === 'clamd' ? 'clamdscan' : 'clamscan'} not located ` +
            `(${scanner.via}: "${CLAMSCAN_PATH}") — ` +
            `uploads will be ${FAIL_CLOSED_WHEN_SCANNER_MISSING ? 'REJECTED' : 'allowed through unscanned'}`
        );
        console.warn(
            `  extension blocklist is still enforced (${BLOCKED_EXTENSIONS.size} types)`
        );
        console.warn('  see SETUP-CLAMAV.md to install it');
    }
});