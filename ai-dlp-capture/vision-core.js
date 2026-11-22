(() => {
  'use strict';
  function rect(value) {
    if (!value || !['x','y','width','height'].every(k => Number.isFinite(value[k]))) throw Error('Invalid localization');
    const { x,y,width,height } = value;
    if (x < 0 || y < 0 || width < .02 || height < .01 || x + width > 1 || y + height > 1) throw Error('Invalid localization');
    return { x,y,width,height };
  }
  function endpoint(value = 'http://127.0.0.1:11434') {
    const url = new URL(value);
    if (url.protocol !== 'http:' || !['127.0.0.1','[::1]'].includes(url.hostname) || url.username || url.password || url.pathname !== '/' || url.search || url.hash) throw Error('Vision requires a loopback-only Ollama endpoint');
    return url.origin;
  }
  function overlap(a,b) {
    const area = Math.max(0, Math.min(a.x+a.width,b.x+b.width)-Math.max(a.x,b.x)) * Math.max(0, Math.min(a.y+a.height,b.y+b.height)-Math.max(a.y,b.y));
    return area / (a.width*a.height+b.width*b.height-area);
  }
  globalThis.AIDLP_VISION_CORE = { rect, endpoint, overlap };
})();
