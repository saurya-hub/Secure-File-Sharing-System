const express = require('express');
const ActivityLog = require('../models/ActivityLog');
const Notification = require('../models/Notification');
const { authenticate, requireRole } = require('../middleware/auth');
const { serializeLog, serializeNotification } = require('../utils/logger');

const router = express.Router();

async function listOwnerActivity(req, res, next) {
  try {
    const limit = Math.max(1, Math.min(Number(req.query.limit || 100), 500));
    const statusFilter = String(req.query.status || '').trim().toLowerCase();
    const activityFilter = String(req.query.activityType || '').trim().toLowerCase();
    const searchQ = String(req.query.q || '').trim().toLowerCase();

    const docs = await ActivityLog.find({ user_id: req.user.id })
      .sort({ created_at: -1 })
      .lean();

    const filtered = docs.map(serializeLog).filter((item) => {
      if (['success', 'blocked', 'info'].includes(statusFilter) && item.status !== statusFilter) {
        return false;
      }
      if (activityFilter && item.activityType.toLowerCase() !== activityFilter) {
        return false;
      }
      if (searchQ) {
        const hay = `${item.actorLabel} ${item.activityType} ${item.action} ${item.fileName} ${item.ipAddress} ${item.detail}`.toLowerCase();
        if (!hay.includes(searchQ)) return false;
      }
      return true;
    });

    return res.json({ logs: filtered.slice(0, limit), total: filtered.length });
  } catch (err) {
    return next(err);
  }
}

// GET /api/activity (canonical) and GET /api/logs (alias) — strictly Owner-only
router.get('/activity', authenticate, requireRole('owner'), listOwnerActivity);
router.get('/logs', authenticate, requireRole('owner'), listOwnerActivity);

// GET /api/notifications — authenticated user's notifications
router.get('/notifications', authenticate, async (req, res, next) => {
  try {
    const docs = await Notification.find({ user_id: req.user.id })
      .sort({ created_at: -1 })
      .limit(50)
      .lean();
    const unreadCount = docs.filter((n) => !n.read).length;
    return res.json({
      notifications: docs.map(serializeNotification),
      unreadCount,
    });
  } catch (err) {
    return next(err);
  }
});

// POST /api/notifications/:id/read
router.post('/notifications/:id/read', authenticate, async (req, res, next) => {
  try {
    const doc = await Notification.findOneAndUpdate(
      { id: req.params.id, user_id: req.user.id },
      { $set: { read: true } },
      { new: true }
    ).lean();
    if (!doc) return res.status(404).json({ error: 'Notification not found.' });
    return res.json({ notification: serializeNotification(doc) });
  } catch (err) {
    return next(err);
  }
});

// POST /api/notifications/read-all
router.post('/notifications/read-all', authenticate, async (req, res, next) => {
  try {
    await Notification.updateMany({ user_id: req.user.id, read: false }, { $set: { read: true } });
    return res.json({ ok: true });
  } catch (err) {
    return next(err);
  }
});

module.exports = router;
