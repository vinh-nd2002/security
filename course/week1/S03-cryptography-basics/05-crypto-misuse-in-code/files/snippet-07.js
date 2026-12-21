// DocShare: keep users' Google Drive refresh tokens encrypted (drive-tokens.js)
const crypto = require('crypto');

const TOKEN_KEY = Buffer.from(
  '3f7a9c2e5b8d1f4a6c0e9b2d7f5a3c1e8b6d4f2a0c9e7b5d3f1a8c6e4b2d0f9a', 'hex');

function sealToken(refreshToken, userId) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', TOKEN_KEY, iv);
  c.setAAD(Buffer.from(`user:${userId}`));
  const ct = Buffer.concat([c.update(refreshToken, 'utf8'), c.final()]);
  return [iv, c.getAuthTag(), ct].map((b) => b.toString('base64')).join('.');
}

function openToken(sealed, userId) {
  const [iv, tag, ct] = sealed.split('.').map((s) => Buffer.from(s, 'base64'));
  const d = crypto.createDecipheriv('aes-256-gcm', TOKEN_KEY, iv);
  d.setAAD(Buffer.from(`user:${userId}`));
  d.setAuthTag(tag);
  return Buffer.concat([d.update(ct), d.final()]).toString('utf8');
}

module.exports = { sealToken, openToken };

if (require.main === module) {
  const sealed = sealToken('1//0gDemoRefreshToken', 1042);
  console.log(sealed, '->', openToken(sealed, 1042));
}
