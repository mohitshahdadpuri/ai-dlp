const assert = require('node:assert/strict');
require('../image-guard.js');

(async () => {
  const guard = globalThis.AIDLP_IMAGE;
  for (const bytes of [Buffer.from([137,80,78,71,13,10,26,10]), Buffer.from([255,216,255]),
    Buffer.from('GIF89a'), Buffer.from('RIFFxxxxWEBP'), Buffer.from('<?xml version="1.0"?><svg>'),
    Buffer.from('\x00\x00\x00\x18ftypheic')]) {
    assert.equal(await guard.isImage(new Blob([bytes]), {name:'notes.txt',mimeType:'text/plain'}), true);
  }
  assert.equal(await guard.isImage(new Blob(['ordinary text']), {name:'notes.txt'}), false);
  assert.equal(await guard.isImage(new Blob(['malformed']), {name:'PHOTO.JPG'}), true);
  assert.equal(await guard.isImage(new Blob(['malformed'], {type:'image/png'}), {name:'upload.bin'}), true);
  console.log('Image classification checks passed, including disguised and malformed images.');
})().catch(error => { console.error(error); process.exitCode = 1; });
