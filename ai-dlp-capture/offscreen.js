/**
 * Offscreen helper — turns a stored Blob into an object URL.
 *
 * The service worker stashes the sanitized bytes in IndexedDB and asks this
 * document to mint a URL that chrome.downloads can save, then to revoke it.
 * That is the entire job; nothing else belongs in here.
 *
 * The DB name and store MUST match native.js, which is the only writer.
 */
'use strict';

const DB_NAME = 'aidlp-native';
const STORE_DOWN = 'downloads';

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (!msg || msg.target !== 'aidlp-offscreen') return;

  if (msg.cmd === 'make-url') {
    idbGet(STORE_DOWN, msg.key)
      .then((blob) => {
        if (!blob) throw new Error('the sanitized blob is missing from IndexedDB');
        sendResponse({ url: URL.createObjectURL(blob) });
      })
      .catch((e) => sendResponse({ error: String((e && e.message) || e) }));
    return true;      // keep the channel open for the async reply
  }

  if (msg.cmd === 'revoke') {
    try { URL.revokeObjectURL(msg.url); } catch (_) {}
    sendResponse({ ok: true });
    return false;
  }

  return false;
});

function idb() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, 1);
    // Only ever a no-op in practice: native.js creates the stores first. Kept
    // so opening from this side cannot fail on a fresh profile.
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains('uploads')) db.createObjectStore('uploads');
      if (!db.objectStoreNames.contains(STORE_DOWN)) db.createObjectStore(STORE_DOWN);
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function idbGet(store, key) {
  const db = await idb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(store, 'readonly');
    const r = tx.objectStore(store).get(key);
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
  });
}
