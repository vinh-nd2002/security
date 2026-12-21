// DocShare: encrypt thumbnails before caching them in Redis (thumb-cache.js)
const crypto = require('crypto');

// 32-byte key, injected from the vault
const KEY = Buffer.from(process.env.CACHE_KEY_HEX, 'hex');
const NONCE = crypto.randomBytes(12);

function seal(plain) {
  const c = crypto.createCipheriv('aes-256-gcm', KEY, NONCE);
  const ct = Buffer.concat([c.update(plain), c.final()]);
  return Buffer.concat([ct, c.getAuthTag()]);
}

function open(sealed) {
  const d = crypto.createDecipheriv('aes-256-gcm', KEY, NONCE);
  d.setAuthTag(sealed.subarray(sealed.length - 16));
  const ct = sealed.subarray(0, sealed.length - 16);
  return Buffer.concat([d.update(ct), d.final()]);
}

module.exports = { seal, open };

if (require.main === module) {
  const a = seal(Buffer.from('thumbnail of doc-1042'));
  const b = seal(Buffer.from('thumbnail of doc-7777'));
  console.log(a.toString('hex'));
  console.log(b.toString('hex'));
  console.log(open(a).toString());
}
