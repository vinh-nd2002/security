// DocShare v2 API: create a share link for a file
// POST /api/files/:id/share   body: { "visibility": "...", "expiresAt": "..." }
const crypto = require('crypto');

router.post('/api/files/:id/share', requireLogin, async (req, res, next) => {
  try {
    const file = await db.files.findById(Number(req.params.id));
    if (!file || file.ownerId !== req.user.id) {
      return res.sendStatus(404);
    }
    const token = crypto.createHash('md5').update(String(file.id)).digest('hex');
    const link = await db.shareLinks.create({
      fileId: file.id,
      token,
      visibility: req.body.visibility || 'anyone_with_link',
      expiresAt: req.body.expiresAt || null,
      createdBy: req.user.id,
    });
    res.status(201).json({ url: `https://docshare.example/s/${link.token}` });
  } catch (err) {
    next(err);
  }
});
