/**
 * Offscreen helper. The worker stashes the sanitized Blob in IndexedDB and asks
 * this document (which has DOM APIs) to turn it into an object URL that
 * chrome.downloads can save. That's the whole job.
 */

const DB_NAME = 'aidlp-sanitizer';
const STORE_DOWN = 'downloads';

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (!msg || msg.target !== 'offscreen') return;

  if (msg.cmd === 'make-url') {
    idbGet(STORE_DOWN, msg.key)
      .then((blob) => {
        if (!blob) throw new Error('sanitized blob missing from IndexedDB');
        sendResponse({ url: URL.createObjectURL(blob) });
      })
      .catch((e) => sendResponse({ error: e.message }));
    return true;
  }

  if (msg.cmd === 'revoke') {
    try {
      URL.revokeObjectURL(msg.url);
    } catch {}
    sendResponse({ ok: true });
    return false;
  }
});

function idb() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, 1);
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
