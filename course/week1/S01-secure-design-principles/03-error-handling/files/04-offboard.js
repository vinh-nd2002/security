// POST /admin/users/:id/offboard   {"managerId": 77}
// Used by support staff when an employee leaves: hands the leaver's
// documents to their manager and closes the account.
// db is a pg.Pool (node-postgres).
router.post('/admin/users/:id/offboard', requireAdmin, async (req, res, next) => {
  const leaverId = req.params.id;
  const managerId = req.body.managerId;
  try {
    await db.query('UPDATE users SET disabled = true WHERE id = $1', [leaverId]);
    await db.query('UPDATE documents SET owner_id = $1 WHERE owner_id = $2',
                   [managerId, leaverId]);
    await db.query('DELETE FROM share_links WHERE created_by = $1', [leaverId]);
    await db.query(
      'INSERT INTO audit_log (action, actor_id, target_id) VALUES ($1, $2, $3)',
      ['user.offboard', req.user.id, leaverId]
    );
    res.json({ status: 'done' });
  } catch (err) {
    next(err);
  }
});
