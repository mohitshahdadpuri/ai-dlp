/* Opt-in until vendor request fixtures have been validated against live sites. */
(() => {
  const ids = ['aidlp-request-main-v1','aidlp-request-bridge-v1'];
  const matches = ['https://chatgpt.com/*','https://chat.openai.com/*','https://claude.ai/*','https://claude.com/*'];
  let queue = Promise.resolve();
  function update() {
    queue = queue.catch(() => {}).then(async () => {
      const enabled = (await chrome.storage.local.get('aidlp_request_guard')).aidlp_request_guard?.enabled === true;
      const registered = await chrome.scripting.getRegisteredContentScripts({ids});
      if (registered.length) await chrome.scripting.unregisterContentScripts({ids:registered.map(x => x.id)});
      if (enabled) await chrome.scripting.registerContentScripts([
        {id:ids[0],matches,js:['request-core.js','request-shim.js'],runAt:'document_start',allFrames:true,world:'MAIN',persistAcrossSessions:true},
        {id:ids[1],matches,js:['request-bridge.js'],runAt:'document_start',allFrames:true,world:'ISOLATED',persistAcrossSessions:true}
      ]);
    });
    // No page payloads or screenshots in diagnostics.
    queue.catch(() => console.warn('[AI-DLP] Could not register request backstop; reload extension and check settings.'));
  }
  chrome.storage.onChanged.addListener((changes,area) => {if (area === 'local' && changes.aidlp_request_guard) update();});
  update();
})();
