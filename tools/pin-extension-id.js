#!/usr/bin/env node
/**
 * Pin an extension's ID by giving it a fixed key.
 * ---------------------------------------------------------------------------
 * Chrome derives an extension's ID from its public key: the first 16 bytes of
 * SHA-256 over the DER SubjectPublicKeyInfo, with each hex nibble mapped 0-f to
 * a-p. An unpacked extension with no `key` in its manifest gets a key invented
 * per profile, which is why the ID changes from machine to machine and why the
 * native host has to be told the ID at install time.
 *
 * Put the public key in the manifest and the ID becomes a constant: the same
 * on every machine, known at build time, safe to bake into an installer.
 *
 * The `key` in manifest.json is the PUBLIC half and belongs in git. The .pem
 * this writes is the PRIVATE half: it is what signs a .crx, and losing it means
 * never being able to ship an update under that ID again. It is written to a
 * gitignored folder — move it somewhere it is actually backed up.
 *
 * Usage:
 *   node tools/pin-extension-id.js --verify
 *   node tools/pin-extension-id.js ai-dlp-capture/manifest.json
 *   node tools/pin-extension-id.js <manifest> --key keys/existing.pem
 */
'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const REPO = path.resolve(__dirname, '..');
const KEY_DIR = path.join(REPO, 'keys');

// Every manifest that talks to the native host, so --verify covers the set
// rather than whichever one someone remembered to check.
const MANIFESTS = [
  'ai-dlp-capture/manifest.json',
  'aidlp-sanitizer/extension/manifest.json'
];

/** Chrome's ID derivation. Verified against aidlp-file-scanner's key/ID pair. */
function idFromPublicKey(b64) {
  const der = Buffer.from(b64, 'base64');
  const hash = crypto.createHash('sha256').update(der).digest('hex').slice(0, 32);
  return [...hash].map((c) => String.fromCharCode(97 + parseInt(c, 16))).join('');
}

function publicKeyB64FromPem(pem) {
  const der = crypto.createPublicKey(pem).export({ type: 'spki', format: 'der' });
  return der.toString('base64');
}

function readManifestKey(file) {
  const raw = fs.readFileSync(file, 'utf8');
  const parsed = JSON.parse(raw);
  return parsed.key || null;
}

// ---- verify ---------------------------------------------------------------

function verify() {
  let missing = 0;
  for (const rel of MANIFESTS) {
    const file = path.join(REPO, rel);
    if (!fs.existsSync(file)) {
      console.log(`  ${rel.padEnd(40)} (no such file)`);
      continue;
    }
    const key = readManifestKey(file);
    if (!key) {
      missing++;
      console.log(`  ${rel.padEnd(40)} NOT PINNED — id changes per profile`);
    } else {
      console.log(`  ${rel.padEnd(40)} ${idFromPublicKey(key)}`);
    }
  }
  if (missing) {
    console.log(`\n${missing} manifest(s) still unpinned. Pin one with:`);
    console.log('  node tools/pin-extension-id.js <path/to/manifest.json>');
  }
  return missing === 0 ? 0 : 1;
}

// ---- pin ------------------------------------------------------------------

function pin(manifestRel, pemPath) {
  const file = path.isAbsolute(manifestRel)
    ? manifestRel
    : path.join(REPO, manifestRel);

  if (!fs.existsSync(file)) throw new Error(`no manifest at ${file}`);

  const raw = fs.readFileSync(file, 'utf8');
  const existing = JSON.parse(raw).key;
  if (existing) {
    // Replacing a key changes the ID, which silently unregisters the extension
    // from the native host and orphans every install of it. Never automatic.
    console.log(`${manifestRel} is already pinned to ${idFromPublicKey(existing)}`);
    console.log('Refusing to replace it: a new key is a new ID, and every native-host');
    console.log('registration and installed copy of the old ID stops working.');
    console.log('Delete the "key" line by hand first if that is really the intent.');
    return 1;
  }

  let privatePem;
  if (pemPath) {
    privatePem = fs.readFileSync(pemPath, 'utf8');
    console.log(`Using the existing private key ${pemPath}`);
  } else {
    // RSA is what Chrome requires; 2048 is what its own "Pack extension" makes.
    const pair = crypto.generateKeyPairSync('rsa', {
      modulusLength: 2048,
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
      publicKeyEncoding: { type: 'spki', format: 'pem' }
    });
    privatePem = pair.privateKey;

    fs.mkdirSync(KEY_DIR, { recursive: true });

    // Name the key after the project the manifest belongs to. Splitting the
    // argument directly breaks on an absolute path, where the first segment is
    // the drive letter — which is how a file called "keys/C" gets made.
    let name = path.basename(path.dirname(file));
    const rel = path.relative(REPO, file);
    if (rel && !rel.startsWith('..') && !path.isAbsolute(rel)) {
      name = rel.split(/[\\/]/)[0];
    }
    name = name.replace(/[^A-Za-z0-9._-]/g, '_');

    pemPath = path.join(KEY_DIR, `${name}.pem`);
    if (fs.existsSync(pemPath)) {
      throw new Error(`${pemPath} already exists — refusing to overwrite a private key`);
    }
    fs.writeFileSync(pemPath, privatePem, { mode: 0o600 });
    console.log(`Wrote the private key to ${pemPath}`);
  }

  const pub = publicKeyB64FromPem(
    crypto.createPublicKey(privatePem).export({ type: 'spki', format: 'pem' })
  );
  const id = idFromPublicKey(pub);

  // Inserted as text rather than re-serialising, so the diff is the one line
  // that changed instead of the whole file.
  //
  // Spaces and tabs only, never \s: \s matches newlines too, and a greedy one
  // at the end swallows the line break, which drops the key a line too low and
  // leaves a blank line behind it.
  const anchor = /^([ \t]*)"version"[ \t]*:[ \t]*"[^"]*",[ \t]*$/m;
  if (!anchor.test(raw)) {
    throw new Error(`could not find a "version" line in ${manifestRel} to insert after`);
  }
  const indent = raw.match(anchor)[1];
  const updated = raw.replace(anchor, (line) => `${line}\n${indent}"key": "${pub}",`);

  JSON.parse(updated); // never write a manifest that will not parse
  fs.writeFileSync(file, updated);

  console.log(`Pinned ${manifestRel}`);
  console.log(`  extension id: ${id}`);
  return { id, pemPath };
}

// ---- main -----------------------------------------------------------------

function main() {
  const args = process.argv.slice(2);

  if (args.length === 0 || args[0] === '--verify') {
    console.log('Extension IDs:\n');
    process.exit(verify());
  }

  const keyAt = args.indexOf('--key');
  const pemPath = keyAt >= 0 ? args[keyAt + 1] : null;
  const manifest = args.find((a) => !a.startsWith('--') && a !== pemPath);

  if (!manifest) {
    console.error('Give a manifest.json to pin, or --verify to list what is pinned.');
    process.exit(2);
  }

  const out = pin(manifest, pemPath);
  if (out === 1) process.exit(1);

  console.log('\nNext:');
  console.log('  * reload the extension — chrome://extensions will show the new id');
  console.log('  * register that id with the native host');
  console.log('  * keep the .pem somewhere backed up; it is the only thing that can');
  console.log('    sign an update for this id, and it must never be committed');
}

if (require.main === module) {
  try {
    main();
  } catch (err) {
    console.error(`error: ${err.message}`);
    process.exit(2);
  }
}

module.exports = { idFromPublicKey, publicKeyB64FromPem };
