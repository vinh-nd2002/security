// DocShare: create a user account and check a login (users.js)
const crypto = require('crypto');

function hashPassword(password) {
  return crypto.createHash('sha256').update(password).digest('hex');
}

async function register(db, email, password) {
  if (password.length < 12) throw new Error('Password too short');
  await db.query(
    'INSERT INTO users (email, password_hash) VALUES ($1, $2)',
    [email, hashPassword(password)]
  );
}

async function checkLogin(db, email, password) {
  const { rows } = await db.query(
    'SELECT password_hash FROM users WHERE email = $1', [email]);
  return rows.length === 1 && rows[0].password_hash === hashPassword(password);
}

module.exports = { register, checkLogin };

if (require.main === module) {
  console.log(hashPassword('Summer2025!docs'));
}
