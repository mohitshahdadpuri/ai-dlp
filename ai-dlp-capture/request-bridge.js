(() => {
  'use strict';
  if (globalThis.__aidlpRequestBridge) return;
  globalThis.__aidlpRequestBridge = true;
  let inflight = 0;
  window.addEventListener('message', async event => {
    const m = event.data;
    if (event.source !== window || event.origin !== location.origin || m?.channel !== 'aidlp-request-v1' || m.type !== 'check' || typeof m.id !== 'string' || m.id.length > 80) return;
    let allow = false;
    if (inflight < 8 && typeof m.body === 'string' && m.body.length <= 256 * 1024 && typeof m.url === 'string' && m.url.length < 4096 && typeof m.method === 'string') {
      inflight++;
      try {
        const result = await chrome.runtime.sendMessage({ type:'AI_DLP_REQUEST_CHECK', url:m.url, method:m.method, body:m.body });
        allow = result?.allow === true;
        if (globalThis.AIDLP_POLICY && (!allow || result?.items?.length)) {
          void AIDLP_POLICY.addHistory({event:'request-backstop',tool:location.hostname,type:allow?'detection':'block',status:allow?'Allowed by policy':'Request blocked',sent:false,items:result?.items || [],detail:''});
        }
      }
      catch (_) {} finally { inflight--; }
    }
    window.postMessage({ channel:'aidlp-request-v1', type:'verdict', id:m.id, allow }, location.origin);
    if (!allow) window.dispatchEvent(new Event('aidlp-request-blocked'));
  });
})();
