#!/usr/bin/env node
// ---------------------------------------------------------------------------
// dlp-host.js — Chrome native messaging host for the local Rust scanner
// ---------------------------------------------------------------------------
//
// Chrome cannot start a process, so it starts THIS, and this starts the exe.
// Protocol on stdin/stdout is Chrome's: a 4-byte little-endian length prefix
// followed by that many bytes of UTF-8 JSON.
//
// NOTHING may be written to stdout except framed messages. A stray
// console.log() corrupts the stream and Chrome kills the port with
// "Error when communicating with the native messaging host". All diagnostics
// go to stderr, which Chrome writes to its own log and otherwise ignores.
//
// Message flow, per file:
//   ext  -> { id, type:'begin', name, size, chunkCount, options }
//   ext  -> { id, type:'chunk', index, data }        (base64, repeated)
//   ext  -> { id, type:'end' }
//   host -> { id, type:'progress', stage, message }  (repeated)
//   host -> { id, type:'result', report } | { id, type:'error', message }
//
// Chunking is not optional: Chrome caps extension->host messages at 1 MB, so
// a 5 MB PDF has to arrive in pieces. Host->extension is capped at 64 MB.
//
// Config via env, or scanner.config.json next to this file:
//   scannerPath   full path to oar-ocr-app.exe
//   scannerDir    cwd for the exe (must hold models/ and patterns.json)
//   patternsFile  defaults to <scannerDir>/patterns.json
//   timeoutMs     defaults to 180000
//   threads       defaults to "2"
// ---------------------------------------------------------------------------

'use strict';

const { spawn } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');

const HERE = __dirname;

function log(...args) {
    process.stderr.write('[dlp-host] ' + args.join(' ') + '\n');
}

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

function loadConfig() {
    let file = {};
    const configPath = path.join(HERE, 'scanner.config.json');
    try {
        if (fs.existsSync(configPath)) file = JSON.parse(fs.readFileSync(configPath, 'utf8'));
    } catch (err) {
        log('bad scanner.config.json:', err.message);
    }

    const exeName = process.platform === 'win32' ? 'oar-ocr-app.exe' : 'oar-ocr-app';

    let scannerPath = process.env.DLP_SCANNER_PATH || file.scannerPath;
    let scannerDir = process.env.DLP_SCANNER_DIR || file.scannerDir;

    // Probe the usual cargo output locations so a fresh checkout often works
    // with no config at all.
    if (!scannerPath) {
        const roots = [scannerDir, path.join(HERE, '..', '..', 'AIDLPRegexOCR'), path.join(HERE, '..', 'scanner')]
            .filter(Boolean);
        for (const root of roots) {
            for (const build of ['release', 'debug']) {
                const candidate = path.join(root, 'target', build, exeName);
                if (fs.existsSync(candidate)) { scannerPath = candidate; break; }
            }
            if (scannerPath) break;
        }
    }
    if (!scannerPath) scannerPath = exeName;   // last resort: PATH lookup

    // The exe resolves models/ and any keyword-list filePath relative to its
    // cwd. target/release/x.exe -> two levels up is the project root.
    if (!scannerDir) {
        scannerDir = fs.existsSync(scannerPath)
            ? path.resolve(path.dirname(scannerPath), '..', '..')
            : HERE;
    }

    return {
        scannerPath,
        scannerDir,
        patternsFile: process.env.DLP_PATTERNS_FILE || file.patternsFile
            || path.join(scannerDir, 'patterns.json'),
        timeoutMs: Number(process.env.DLP_SCAN_TIMEOUT_MS || file.timeoutMs) || 180 * 1000,
        threads: String(process.env.DLP_SCANNER_THREADS || file.threads || '2'),
        dbPath: process.env.DLP_SCANNER_DB || file.dbPath || null
    };
}

const CONFIG = loadConfig();
log('scanner:', CONFIG.scannerPath);
log('cwd:', CONFIG.scannerDir);

function describeEnvironment() {
    return {
        scannerPath: CONFIG.scannerPath,
        scannerFound: fs.existsSync(CONFIG.scannerPath),
        scannerDir: CONFIG.scannerDir,
        patternsFile: CONFIG.patternsFile,
        patternsFound: fs.existsSync(CONFIG.patternsFile),
        // run_scan builds the OCR pipeline before it looks at the file type, so
        // a missing models/ fails even a .txt scan. Worth reporting up front.
        modelsFound: fs.existsSync(path.join(CONFIG.scannerDir, 'models')),
        hostVersion: '1.0.0',
        nodeVersion: process.version
    };
}

// ---------------------------------------------------------------------------
// Chrome stdio framing
// ---------------------------------------------------------------------------

function send(message) {
    const body = Buffer.from(JSON.stringify(message), 'utf8');
    const header = Buffer.alloc(4);
    header.writeUInt32LE(body.length, 0);
    process.stdout.write(Buffer.concat([header, body]));
}

let inbox = Buffer.alloc(0);

process.stdin.on('data', (chunk) => {
    inbox = Buffer.concat([inbox, chunk]);

    // A single stdin read can carry several messages, or half of one.
    for (;;) {
        if (inbox.length < 4) return;
        const length = inbox.readUInt32LE(0);
        if (inbox.length < 4 + length) return;

        const body = inbox.subarray(4, 4 + length);
        inbox = inbox.subarray(4 + length);

        let message;
        try {
            message = JSON.parse(body.toString('utf8'));
        } catch (err) {
            log('unparsable message:', err.message);
            continue;
        }
        handle(message).catch((err) => {
            log('handler threw:', err && err.stack);
            send({ id: message.id, type: 'error', message: String((err && err.message) || err) });
        });
    }
});

// Chrome closes stdin when the port disconnects. Clean up and exit rather than
// lingering as an orphan process.
process.stdin.on('end', () => {
    for (const job of jobs.values()) safeUnlink(job.tempPath);
    process.exit(0);
});

// ---------------------------------------------------------------------------
// Job assembly
// ---------------------------------------------------------------------------

const jobs = new Map();

// classify_file is extension-based with no magic-byte sniffing, so the temp
// file MUST keep the original extension or the exe reports it Unsupported and
// reads nothing.
function tempPathFor(name) {
    const ext = path.extname(name || '') || '.bin';
    const stem = crypto.randomBytes(8).toString('hex');
    return path.join(os.tmpdir(), `aidlp-${stem}${ext}`);
}

function safeUnlink(p) {
    if (!p) return;
    try { fs.unlinkSync(p); } catch { /* already gone */ }
}

async function handle(message) {
    switch (message.type) {
        case 'hello':
            return send({ type: 'hello', ok: true, environment: describeEnvironment() });

        case 'begin': {
            const tempPath = tempPathFor(message.name);
            jobs.set(message.id, {
                name: message.name,
                size: message.size,
                chunkCount: message.chunkCount,
                received: 0,
                tempPath,
                handle: fs.createWriteStream(tempPath),
                options: message.options || {},
                startedAt: Date.now()
            });
            return send({ id: message.id, type: 'progress', stage: 'receiving', message: 'Receiving file…' });
        }

        case 'chunk': {
            const job = jobs.get(message.id);
            if (!job) return send({ id: message.id, type: 'error', message: 'unknown job id' });

            await new Promise((resolve, reject) => {
                job.handle.write(Buffer.from(message.data, 'base64'), (err) => err ? reject(err) : resolve());
            });
            job.received += 1;

            if (job.chunkCount > 1) {
                send({
                    id: message.id, type: 'progress', stage: 'receiving',
                    message: `Receiving file… ${job.received}/${job.chunkCount}`
                });
            }
            return;
        }

        case 'end': {
            const job = jobs.get(message.id);
            if (!job) return send({ id: message.id, type: 'error', message: 'unknown job id' });

            await new Promise((resolve) => job.handle.end(resolve));

            send({ id: message.id, type: 'progress', stage: 'scanning', message: 'Scanning…' });
            try {
                const report = await runScanner(job);
                send({ id: message.id, type: 'result', report });
            } catch (err) {
                send({ id: message.id, type: 'error', message: String((err && err.message) || err) });
            } finally {
                safeUnlink(job.tempPath);
                jobs.delete(message.id);
            }
            return;
        }

        case 'cancel': {
            const job = jobs.get(message.id);
            if (job) {
                if (job.proc) job.proc.kill();
                try { job.handle.end(); } catch { /* ignore */ }
                safeUnlink(job.tempPath);
                jobs.delete(message.id);
            }
            return;
        }

        default:
            return send({ id: message.id, type: 'error', message: `unknown message type: ${message.type}` });
    }
}

// ---------------------------------------------------------------------------
// Running the exe
// ---------------------------------------------------------------------------
//
// Scans run one at a time. ocr_scanned_pdf writes page images to a FIXED temp
// prefix (oar_ocr_pdf_page-*.png), so two concurrent scanned-PDF scans read
// and delete each other's pages. Drop this queue once that uses a unique
// prefix like the rest of main.rs does.
let queue = Promise.resolve();

function runScanner(job) {
    const task = () => spawnScanner(job);
    const run = queue.then(task, task);
    queue = run.then(() => undefined, () => undefined);
    return run;
}

function spawnScanner(job) {
    return new Promise((resolve, reject) => {
        const args = [
            'scan', job.tempPath,
            '--patterns-file', CONFIG.patternsFile,
            '--output', 'json',
            '--threads', CONFIG.threads
        ];

        // NOTE: --quiet is deliberately NOT passed. The classification result is
        // only ever printed to stderr as a "Classification: …" line and is
        // suppressed by --quiet, so quiet mode would mean no category in the
        // report. JSON still comes out clean on stdout either way.
        if (job.options.classify) {
            args.push('--classify');
            if (job.options.confidenceThreshold) {
                args.push('--confidence-threshold', String(job.options.confidenceThreshold));
            }
        }
        if (job.options.minConfidence) args.push('--min-confidence', String(job.options.minConfidence));
        if (CONFIG.dbPath) args.push('--db-path', CONFIG.dbPath);

        let proc;
        try {
            proc = spawn(CONFIG.scannerPath, args, { cwd: CONFIG.scannerDir });
        } catch (err) {
            return reject(new Error(`could not start scanner: ${err.code || err.message}`));
        }
        job.proc = proc;

        let stdout = '';
        let stderr = '';
        let settled = false;

        const timer = setTimeout(() => {
            if (settled) return;
            settled = true;
            proc.kill();
            reject(new Error(`scan timed out after ${CONFIG.timeoutMs}ms`));
        }, CONFIG.timeoutMs);

        proc.stdout.on('data', (d) => { stdout += d.toString(); });
        proc.stderr.on('data', (d) => { stderr += d.toString(); });

        // Without this, a missing exe raises an unhandled 'error' event and
        // takes the host down mid-conversation.
        proc.on('error', (err) => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            reject(new Error(err.code === 'ENOENT'
                ? `scanner not found at ${CONFIG.scannerPath} — run cargo build --release or fix scanner.config.json`
                : `scanner failed to start: ${err.message}`));
        });

        proc.on('close', (code) => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);

            if (code !== 0) {
                return reject(new Error(
                    `scanner exited with ${code}: ${lastLines(stderr, 3) || 'no output'}`
                ));
            }

            const json = parseJson(stdout);
            if (!json) {
                return reject(new Error(`scanner produced no parsable JSON: ${lastLines(stderr, 3)}`));
            }

            const matches = (json.sensitive_matches || []).map((m) => ({
                label: m.label,
                matchedText: m.matched_text,
                source: m.source,
                isImageMatch: !!m.is_image_match,
                regex: m.regex
            }));

            resolve({
                fileName: job.name,
                fileSize: job.size,
                fileType: json.mode,
                scannedAt: new Date().toISOString(),
                durationMs: Date.now() - job.startedAt,
                matched: matches.length > 0,
                matchCount: matches.length,
                labels: [...new Set(matches.map((m) => m.label))],
                matches,
                ocrRegions: json.ocr_regions || null,
                classification: parseClassification(stderr),
                warnings: collectWarnings(stderr)
            });
        });
    });
}

// The exe writes progress lines to stderr, but take the outermost JSON object
// from stdout rather than assuming stdout holds nothing else.
function parseJson(stdout) {
    const start = stdout.indexOf('{');
    const end = stdout.lastIndexOf('}');
    if (start === -1 || end <= start) return null;
    try { return JSON.parse(stdout.slice(start, end + 1)); } catch { return null; }
}

// "Classification: Finance (confidence 0.612, threshold 0.500)"
// "Classification: below threshold 0.500 — Unclassified (best guess: HR at 0.41)"
function parseClassification(stderr) {
    const below = stderr.match(/Classification:\s*below threshold\s*([\d.]+).*?best guess:\s*(\w+)\s+at\s+([\d.]+)/i);
    if (below) {
        return {
            classified: false, category: below[2],
            confidence: Number(below[3]), threshold: Number(below[1])
        };
    }
    const ok = stderr.match(/Classification:\s*(\w+)\s*\(confidence\s*([\d.]+),\s*threshold\s*([\d.]+)\)/i);
    if (ok) {
        return {
            classified: true, category: ok[1],
            confidence: Number(ok[2]), threshold: Number(ok[3])
        };
    }
    if (/Classification:/.test(stderr)) return { classified: false, category: 'Unclassified' };
    return null;
}

// Surface the exe's own warnings — a skipped pattern is the difference between
// "this file is clean" and "half the rules never compiled".
function collectWarnings(stderr) {
    return stderr.split(/\r?\n/)
        .filter((line) => /^(Warning|warning:)/.test(line.trim()))
        .map((line) => line.trim())
        .slice(0, 20);
}

function lastLines(text, n) {
    return text.split(/\r?\n/).filter(Boolean).slice(-n).join(' | ');
}
