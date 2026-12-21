// GET /api/docs/:id  returns the details of one document
router.get('/api/docs/:id', requireLogin, async (req, res) => {
  const sql = 'SELECT id, title, size_bytes, storage_key FROM documents ' +
              'WHERE id = $1 AND owner_id = $2';
  try {
    const { rows } = await db.query(sql, [req.params.id, req.user.id]);
    if (rows.length === 0) {
      return res.status(404).json({ error: 'Not found' });
    }
    res.json(rows[0]);
  } catch (err) {
    res.status(500).json({
      error: err.message,
      query: sql,
      params: [req.params.id, req.user.id],
      stack: err.stack,
    });
  }
});
