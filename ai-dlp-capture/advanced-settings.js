(() => {
  const requestToggle = document.getElementById('request-enabled');
  chrome.storage.local.get('aidlp_request_guard').then(r => { requestToggle.checked = r.aidlp_request_guard?.enabled === true; });
  requestToggle.onchange = async () => {
    await chrome.storage.local.set({aidlp_request_guard:{enabled:requestToggle.checked}});
    document.getElementById('request-status').textContent = 'Saved. Reload open tabs to apply.';
  };
  const el = id => document.getElementById('visual-'+id);
  chrome.storage.local.get('aidlp_visual').then(res => {
    const c = res.aidlp_visual || {};
    el('enabled').checked = c.enabled === true;
    el('endpoint').value = c.endpoint || 'http://127.0.0.1:11434';
    el('model').value = c.model || 'gemma3:4b';
  });
  async function save() {
    const endpoint = AIDLP_VISION_CORE.endpoint(el('endpoint').value.trim());
    const model = el('model').value.trim();
    if (!model || model.length > 80) throw Error('Enter a valid local model name');
    await chrome.storage.local.set({aidlp_visual:{enabled:el('enabled').checked,endpoint,model}});
  }
  el('save').onclick = async () => {
    try { await save(); el('status').textContent = 'Saved. Reload the tab to retry discovery.'; }
    catch (e) { el('status').textContent = e.message; }
  };
  el('check').onclick = async () => {
    el('check').disabled = true;
    try {
      await save(); el('status').textContent = 'Checking vision with a synthetic image…';
      const result = await chrome.runtime.sendMessage({type:'AI_DLP_VISION_CHECK'});
      el('status').textContent = result?.ok ? 'Local vision passed the localization check.' : 'Local vision unavailable or calibration failed. No chat screenshot was sent.';
    } catch (e) { el('status').textContent = e.message; }
    finally { el('check').disabled = false; }
  };
})();
