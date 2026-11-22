/* Low-frequency, opt-in discovery. Images locate editors, never scan PII. */
(() => {
  'use strict';
  function create({ doc, win, discovery }) {
    const core = AIDLP_VISION_CORE, selectorFor = AIDLP_DISCOVERY.selectorFor;
    let current = null, pending = null, attempt = '', cacheLoaded = false, cache = null;
    const key = 'aidlp_visual_locator:' + win.location.origin;
    const route = () => win.location.origin + win.location.pathname;
    const view = () => JSON.stringify([win.location.href,win.innerWidth,win.innerHeight,win.scrollX,win.scrollY,win.visualViewport?.scale,win.visualViewport?.offsetLeft,win.visualViewport?.offsetTop]);
    const signature = el => JSON.stringify([el.tagName,el.getAttribute('role'),el.getAttribute('type'),
      Math.round(el.getBoundingClientRect().width / win.innerWidth * 10),
      Math.round(el.getBoundingClientRect().height / win.innerHeight * 10)]);
    const valid = el => !!el?.isConnected && discovery.isVisualCandidate(el);
    function locator(el) {
      const chain = [];
      while (el) {
        const sel = selectorFor(el); if (!sel) return null;
        chain.unshift(sel);
        const root = el.getRootNode();
        if (root === doc) return chain;
        el = root.host;
        if (chain.length > 8) return null;
      }
      return null;
    }
    function restore(chain) {
      if (!Array.isArray(chain) || !chain.length || chain.length > 8) return null;
      let root = doc, el;
      try {
        for (let i = 0; i < chain.length; i++) {
          const hits = root.querySelectorAll(chain[i]);
          if (hits.length !== 1) return null;
          el = hits[0]; if (i < chain.length-1) root = el.shadowRoot;
          if (!root) return null;
        }
      } catch (_) { return null; }
      return valid(el) ? el : null;
    }
    function get() {
      if (current?.route === route() && valid(current.el)) return current.el;
      current = null;
      if (cache?.version === 1 && cache.route === route() && Date.now()-cache.at < 30*86400000) {
        const el = restore(cache.chain);
        if (el && signature(el) === cache.signature) { current = {el,route:route()}; return el; }
        cache = null;
      }
      return null;
    }
    function resolve(box) {
      core.rect(box);
      // Pinch zoom/offset viewports require a different coordinate transform.
      if (win.visualViewport && (win.visualViewport.scale !== 1 || win.visualViewport.offsetLeft || win.visualViewport.offsetTop)) return null;
      const points = [[.5,.5],[.25,.5],[.75,.5]], candidates = new Set();
      for (const [fx,fy] of points) {
        const x = (box.x+box.width*fx)*win.innerWidth, y = (box.y+box.height*fy)*win.innerHeight;
        let root = doc, hit;
        for (let level = 0; level < 8; level++) {
          hit = root.elementFromPoint?.(x,y); if (!hit) break;
          const el = hit.closest?.('textarea, input, [contenteditable="true"], [contenteditable=""], [contenteditable="plaintext-only"]');
          if (valid(el)) candidates.add(el);
          if (!hit.shadowRoot) break;
          root = hit.shadowRoot;
        }
      }
      if (candidates.size !== 1) return null;
      const el = [...candidates][0], r = el.getBoundingClientRect();
      const normalized = {x:r.left/win.innerWidth,y:r.top/win.innerHeight,width:r.width/win.innerWidth,height:r.height/win.innerHeight};
      return core.overlap(box,normalized) >= .45 ? el : null;
    }
    async function run() {
      if (win.top !== win) return null;
      const config = (await chrome.storage.local.get('aidlp_visual')).aidlp_visual;
      if (!config?.enabled) return null;
      if (!cacheLoaded) { cache = (await chrome.storage.local.get(key))[key]; cacheLoaded = true; }
      if (get()) return get();
      if (attempt === route()) return null;
      attempt = route();
      const before = view(); let changed = false;
      const observer = new MutationObserver(() => { changed = true; });
      observer.observe(doc.documentElement,{childList:true,subtree:true,attributes:true});
      const moved = () => { changed = true; };
      win.addEventListener('scroll',moved,true); win.addEventListener('resize',moved);
      try {
        const result = await chrome.runtime.sendMessage({type:'AI_DLP_VISION_LOCATE'});
        if (!result?.ok || changed || before !== view()) return null;
        const el = resolve(result.box); if (!el) return null;
        current = {el,route:route()};
        const chain = locator(el);
        if (chain) {
          cache = {version:1,route:route(),chain,signature:signature(el),at:Date.now()};
          await chrome.storage.local.set({[key]:cache});
        }
        return el;
      } finally {
        observer.disconnect(); win.removeEventListener('scroll',moved,true); win.removeEventListener('resize',moved);
      }
    }
    return {get,resolve,restore,locate:() => pending || (pending = run().catch(() => null).finally(() => {pending = null;}))};
  }
  globalThis.AIDLP_VISUAL = {create};
})();
