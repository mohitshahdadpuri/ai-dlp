/* Shared by the service worker and isolated content scripts. */
globalThis.AIDLP_IMAGE = {
  async isImage(blob, meta = {}) {
    if (/^image\//i.test(meta.mimeType || blob.type || '') || /\.(png|jpe?g|gif|webp|bmp|tiff?|svg|avif|heic|heif|ico)$/i.test(meta.name || blob.name || '')) return true;
    const b = new Uint8Array(await blob.slice(0, 1024).arrayBuffer());
    const s = Array.from(b, c => String.fromCharCode(c)).join('');
    return (b[0] === 137 && s.slice(1,4) === 'PNG') || (b[0] === 255 && b[1] === 216) ||
      /^(GIF8|BM|II\x2a\x00|MM\x00\x2a)/.test(s) || (s.startsWith('RIFF') && s.slice(8,12) === 'WEBP') ||
      s.slice(4,8) === 'ftyp' || /<svg[\s>]/i.test(s) || (b[0] === 0 && b[1] === 0 && b[2] === 1 && b[3] === 0);
  }
};
