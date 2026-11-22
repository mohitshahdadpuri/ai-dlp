/* MAIN world: cooperative backstop, not a boundary against hostile page JS. */
(() => {
  'use strict';
  if (globalThis.__aidlpRequestInstalled) return;
  globalThis.__aidlpRequestInstalled = true;
  const core = globalThis.AIDLP_REQUEST_CORE;
  const originalFetch = window.fetch.bind(window);
  const timeout = 12000, pending = new Map();
  let sequence = 0;
  const denied = () => {
    window.dispatchEvent(new Event('aidlp-request-blocked'));
    return new DOMException('AI DLP blocked this request. Edit sensitive text or use a supported text-only request.', 'NotAllowedError');
  };
  function check(url, method, body) {
    if (pending.size >= 8) return Promise.reject(denied());
    return new Promise((resolve, reject) => {
      const id = `${Date.now()}-${++sequence}`;
      const timer = setTimeout(() => { pending.delete(id); reject(denied()); }, timeout);
      pending.set(id, { finish: value => { clearTimeout(timer); pending.delete(id); value ? resolve() : reject(denied()); } });
      window.postMessage({ channel:'aidlp-request-v1', type:'check', id, url, method, body }, location.origin);
    });
  }
  window.addEventListener('message', event => {
    if (event.source !== window || event.origin !== location.origin) return;
    const m = event.data;
    if (m?.channel === 'aidlp-request-v1' && m.type === 'verdict' && pending.has(m.id)) pending.get(m.id).finish(m.allow === true);
  });
  async function boundedText(request) {
    const reader = request.body?.getReader();
    if (!reader) return '';
    const chunks = []; let size = 0, cancelled = false;
    const stop = () => { cancelled = true; void reader.cancel(); };
    const timer = setTimeout(stop, timeout);
    request.signal.addEventListener('abort', stop, {once:true});
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        size += value.length;
        if (size > core.MAX_BYTES) throw denied();
        chunks.push(value);
      }
    } catch (e) { void reader.cancel(); throw e; }
    finally { clearTimeout(timer); request.signal.removeEventListener('abort', stop); }
    if (cancelled) throw denied();
    const bytes = new Uint8Array(size); let at = 0;
    for (const chunk of chunks) { bytes.set(chunk, at); at += chunk.length; }
    return new TextDecoder('utf-8', { fatal:true }).decode(bytes);
  }
  window.fetch = async function(input, init) {
    const url = input instanceof Request ? input.url : String(input);
    const method = init?.method || (input instanceof Request ? input.method : 'GET');
    if (!core.route(url, location.href, method)) return originalFetch(input, init);
    // Streams and non-JSON bodies have no supported replay protocol.
    if (init?.body instanceof ReadableStream) throw denied();
    const request = new Request(input, init);
    if (!/^application\/json(?:;|$)/i.test(request.headers.get('content-type') || '')) throw denied();
    const body = await boundedText(request);
    if (request.signal.aborted) throw request.signal.reason;
    await check(request.url, request.method, body);
    if (request.signal.aborted) throw request.signal.reason;
    return originalFetch(new Request(request, { body }));
  };
  const proto = XMLHttpRequest.prototype;
  const open = proto.open, send = proto.send, abort = proto.abort;
  const states = new WeakMap();
  proto.open = function(method, url, async = true, ...rest) {
    states.set(this, { method:String(method), url:new URL(url, location.href).href, async:!!async, sent:false });
    return open.call(this, method, url, async, ...rest);
  };
  proto.abort = function() { states.delete(this); return abort.call(this); };
  proto.send = function(body) {
    const state = states.get(this);
    if (!state || !core.route(state.url, location.href, state.method)) return send.call(this, body);
    if (!state.async || typeof body !== 'string' || new TextEncoder().encode(body).length > core.MAX_BYTES) throw denied();
    if (state.sent) throw new DOMException('Request already sent', 'InvalidStateError');
    state.sent = true;
    const fail = () => {
      if (states.get(this) !== state) return;
      states.delete(this); abort.call(this);
      this.dispatchEvent(new ProgressEvent('error'));
      this.dispatchEvent(new ProgressEvent('loadend'));
    };
    check(state.url, state.method, body).then(() => {
      if (states.get(this) !== state) return;
      try { send.call(this, body); } catch (_) { fail(); }
    }, fail);
  };
  // Beacon cannot wait for an async verdict while preserving its boolean API.
  const beacon = navigator.sendBeacon?.bind(navigator);
  if (beacon) navigator.sendBeacon = (url, body) => {
    if (core.route(String(url), location.href, 'POST')) { denied(); return false; }
    return beacon(url, body);
  };
  // No vendor WebSocket message schema is verified yet. Fail closed on
  // protected route sockets; leave unrelated sockets alone. Do not imply that
  // handshake interception inspects arbitrary WebSocket/WebRTC traffic.
  const wsSend = WebSocket.prototype.send;
  WebSocket.prototype.send = function(body) {
    const httpUrl = this.url.replace(/^ws:/, 'http:').replace(/^wss:/, 'https:');
    if (core.route(httpUrl, location.href, 'POST')) throw denied();
    return wsSend.call(this, body);
  };
})();
