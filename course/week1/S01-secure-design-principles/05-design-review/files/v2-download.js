// DocShare v2 API: download a file
// GET /api/files/:id/download
router.get('/api/files/:id/download', requireLogin, async (req, res, next) => {
  try {
    const file = await db.files.findById(Number(req.params.id));
    if (!file) {
      return res.sendStatus(404);
    }
    const stream = await storage.getObjectStream('docshare-files', file.storageKey);
    res.attachment(file.name);
    stream.pipe(res);
  } catch (err) {
    next(err);
  }
});
