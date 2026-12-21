// DocShare: encrypt employees' national ID numbers in the HR table (pii.js)
const crypto = require('crypto');

// 32-byte key, injected from the vault
const KEY = Buffer.from(process.env.PII_KEY_HEX, 'hex');
// same input -> same output, so we can search by ID
const IV = Buffer.alloc(16, 0);

function encryptId(nationalId) {
  const c = crypto.createCipheriv('aes-256-cbc', KEY, IV);
  const ct = Buffer.concat([c.update(nationalId, 'utf8'), c.final()]);
  return ct.toString('base64');
}

function decryptId(stored) {
  const d = crypto.createDecipheriv('aes-256-cbc', KEY, IV);
  const buf = Buffer.from(stored, 'base64');
  return Buffer.concat([d.update(buf), d.final()]).toString('utf8');
}

async function findEmployeeByNationalId(db, nationalId) {
  const { rows } = await db.query(
    'SELECT * FROM employees WHERE national_id_enc = $1', [encryptId(nationalId)]);
  return rows[0];
}

module.exports = { encryptId, decryptId, findEmployeeByNationalId };

if (require.main === module) {
  console.log(encryptId('079203001234'), encryptId('079203001234'));
}
