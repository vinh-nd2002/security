// lib/log.js: the logger every DocShare route uses
const fs = require('fs');

function log(msg) {
  const line = new Date().toLocaleString() + ' ' + msg + '\n';
  fs.appendFileSync('/tmp/docshare.log', line);
}

module.exports = { log };


// routes/auth.js
router.post('/login', async (req, res) => {
  log('login attempt email=' + req.body.email + ' password=' + req.body.password);
  const user = await users.verify(req.body.email, req.body.password);
  if (!user) {
    return res.status(401).json({ error: 'Email or password is incorrect' });
  }
  req.session.userId = user.id;
  log('user ' + req.body.email + ' logged in, session ' + req.sessionID);
  res.json({ ok: true });
});


// routes/admin.js
router.post('/admin/users/export', requireAdmin, async (req, res) => {
  const csv = await users.exportAll();
  res.type('text/csv').send(csv);
});
