/* Versioned request adapters. Unknown payloads on protected routes fail closed. */
(() => {
  'use strict';
  const MAX_BYTES = 256 * 1024;
  const hosts = new Set(['chatgpt.com', 'chat.openai.com', 'claude.ai', 'claude.com']);
  function route(url, base, method = 'POST') {
    if (typeof method !== 'string' || typeof url !== 'string' || typeof base !== 'string') return null;
    let u, page;
    try { u = new URL(url, base); page = new URL(base); } catch (_) { return null; }
    if (!hosts.has(page.hostname) || u.origin !== page.origin || !['POST','PUT','PATCH'].includes(method.toUpperCase())) return null;
    if (page.hostname === 'chatgpt.com' || page.hostname === 'chat.openai.com') {
      if (/^\/backend-api\/(?:f\/)?conversation(?:\/|$)/.test(u.pathname)) return 'chatgpt';
      if (/^\/backend-api\/files(?:\/|$)/.test(u.pathname)) return 'unsupported-upload';
    } else {
      if (/^\/api\/organizations\/[^/]+\/chat_conversations\/[^/]+\/(?:completion|retry_completion)(?:\/|$)/.test(u.pathname)) return 'claude';
      if (/^\/api\/organizations\/[^/]+\/(?:upload|files)(?:\/|$)/.test(u.pathname)) return 'unsupported-upload';
    }
    return null;
  }
  const object = x => x && typeof x === 'object' && !Array.isArray(x);
  function inspect(kind, raw) {
    if (typeof raw !== 'string' || new TextEncoder().encode(raw).length > MAX_BYTES) throw Error('Unsupported request body');
    let data;
    try { data = JSON.parse(raw); } catch (_) { throw Error('Expected JSON'); }
    if (!object(data) || kind === 'unsupported-upload') throw Error('Unsupported request schema');
    const texts = [];
    // Scan every string, including metadata and new vendor fields: fields cannot
    // smuggle text around the declared schema. Binary/reference attachment data
    // is not considered inspected just because its file ID is clean.
    function walk(value, depth = 0) {
      if (depth > 20) throw Error('Request nesting limit');
      if (typeof value === 'string' || typeof value === 'number') { texts.push(String(value)); return; }
      if (Array.isArray(value)) { for (const item of value) walk(item, depth + 1); return; }
      if (object(value)) for (const [key, item] of Object.entries(value)) {
        if (/(attachment|file|image|audio|asset|upload)/i.test(key) && item != null && item !== false && !(Array.isArray(item) && !item.length)) throw Error('Attachment protocol is not supported');
        texts.push(key); walk(item, depth + 1);
      }
    }
    if (kind === 'chatgpt') {
      if (!['next','variant','continue'].includes(data.action) || !Array.isArray(data.messages)) throw Error('Unknown conversation schema');
      for (const m of data.messages) {
        if (!object(m) || !object(m.author) || !['user','assistant','system'].includes(m.author.role) || !object(m.content) || m.content.content_type !== 'text' || !Array.isArray(m.content.parts) || m.content.parts.some(x => typeof x !== 'string')) throw Error('Unsupported message content');
      }
      if (!data.messages.length && data.action === 'next') throw Error('Missing message');
    } else if (kind === 'claude') {
      if (typeof data.prompt !== 'string') throw Error('Unknown completion schema');
    } else throw Error('Unsupported transport schema');
    walk(data);
    return texts.join('\n');
  }
  function cleanVerdict(result, requireLlm = true) {
    if (!result || typeof result.danger !== 'boolean' || !Array.isArray(result.matches)) return false;
    if (!result.llm || !(requireLlm ? ['ok'] : ['ok','disabled']).includes(result.llm.status)) return false;
    if (result.danger && !result.matches.length) return false;
    return result.matches.every(m => ['allow','warn'].includes(m.action));
  }
  globalThis.AIDLP_REQUEST_CORE = { MAX_BYTES, route, inspect, cleanVerdict };
})();
