/**
 * Finds declarations that are never referenced anywhere else in the codebase.
 *
 *   node tools/deadscan.js *.js ../server/server.js
 *
 * EXPECT FALSE POSITIVES. Strings and template literals are stripped before
 * counting, so a name used only inside one — ACCENT, HOST_ID, POS_KEY — looks
 * unused and is not. Same for the commented-out-code heuristic, which flags any
 * comment line that happens to start like a statement. Check each hit against
 * the raw source before deleting anything.
 *
 * Crude but useful: strips comments and strings first, then counts identifier
 * occurrences. Anything appearing exactly once (its own declaration) is a
 * candidate. Reports candidates, not verdicts — cross-file globals and
 * dynamically-referenced names need a human look.
 */
const fs = require('fs');
const path = require('path');

const FILES = process.argv.slice(2);

// Comments and string/template literals are stripped so a name mentioned only
// in prose or in a commented-out block does not count as a use.
function strip(src) {
  return src
    .replace(/\/\*[\s\S]*?\*\//g, ' ')
    .replace(/(^|[^:])\/\/[^\n]*/g, '$1 ')
    .replace(/`(?:\\[\s\S]|[^`\\])*`/g, '``')
    .replace(/'(?:\\[\s\S]|[^'\\])*'/g, "''")
    .replace(/"(?:\\[\s\S]|[^"\\])*"/g, '""');
}

const sources = {};
for (const f of FILES) sources[f] = strip(fs.readFileSync(f, 'utf8'));
const all = Object.values(sources).join('\n');

const DECL = [
  /\bfunction\s+([A-Za-z_$][\w$]*)/g,
  /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=/g
];

const rows = [];
for (const [file, src] of Object.entries(sources)) {
  const seen = new Set();
  for (const re of DECL) {
    let m;
    while ((m = re.exec(src))) {
      const name = m[1];
      if (seen.has(name)) continue;
      seen.add(name);
      const uses = (all.match(new RegExp(`\\b${name.replace(/\$/g, '\\$')}\\b`, 'g')) || []).length;
      if (uses <= 1) rows.push({ file: path.basename(file), name, uses });
    }
  }
}

// Commented-out code: a comment line that looks like a statement rather than prose.
const commented = [];
for (const f of FILES) {
  fs.readFileSync(f, 'utf8').split('\n').forEach((line, i) => {
    const t = line.trim();
    if (!/^\/\/\s*\S/.test(t)) return;
    const body = t.replace(/^\/\/\s?/, '');
    if (/^(const|let|var|function|if|for|return|})\b/.test(body) ||
        /[;{}]\s*$/.test(body) || /^\w[\w.$]*\s*\(/.test(body)) {
      commented.push({ file: path.basename(f), line: i + 1, text: t.slice(0, 76) });
    }
  });
}

console.log('=== declared but never referenced elsewhere ===');
if (!rows.length) console.log('  (none)');
for (const r of rows) console.log(`  ${r.file.padEnd(14)} ${r.name}`);

console.log('\n=== commented-out code ===');
if (!commented.length) console.log('  (none)');
for (const c of commented) console.log(`  ${c.file}:${c.line}  ${c.text}`);
