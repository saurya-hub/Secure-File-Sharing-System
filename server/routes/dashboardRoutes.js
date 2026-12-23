const crypto = require('crypto');
const express = require('express');
const FileModel = require('../models/File');
const Share = require('../models/Share');
const User = require('../models/User');
const ActivityLog = require('../models/ActivityLog');
const Notification = require('../models/Notification');
const { ContactMessage, ShareRequest } = require('../models/ExtraModels');
const { authenticate, requireRole } = require('../middleware/auth');
const { createNotification, nowIso, recordActivity, serializeLog, serializeNotification } = require('../utils/logger');

const router = express.Router();
const EMAIL_RE = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;

function computeShareStatus(doc) {
  if (doc.revoked) return 'revoked';
  if (doc.expires_at && new Date(doc.expires_at).getTime() <= Date.now()) return 'expired';
  if (doc.max_downloads != null && (doc.download_count || 0) >= doc.max_downloads) return 'limit_reached';
  return 'active';
}

// GET /api/dashboard/stats (Owner)
router.get('/dashboard/stats', authenticate, requireRole('owner'), async (req, res, next) => {
  try {
    const [files, shares, pendingRequests, blockedAttempts, recentLogs] = await Promise.all([
      FileModel.find({ owner_id: req.user.id }).lean(),
      Share.find({ owner_id: req.user.id }).lean(),
      ShareRequest.countDocuments({ owner_id: req.user.id, status: 'pending' }),
      ActivityLog.countDocuments({ user_id: req.user.id, status: 'blocked' }),
      ActivityLog.find({ user_id: req.user.id }).sort({ created_at: -1 }).limit(8).lean(),
    ]);

    const activeShares = shares.filter((s) => computeShareStatus(s) === 'active');
    const sharedFileIds = new Set(activeShares.map((s) => s.file_id));

    return res.json({
      totalFiles: files.length,
      totalSharedFiles: sharedFileIds.size,
      storageBytes: files.reduce((acc, f) => acc + (f.size_bytes || 0), 0),
      activeShares: activeShares.length,
      totalShares: shares.length,
      revokedShares: shares.filter((s) => s.revoked).length,
      pendingRequests,
      totalDownloads: shares.reduce((acc, s) => acc + (s.download_count || 0), 0),
      blockedAttempts,
      recentLogs: recentLogs.map(serializeLog),
    });
  } catch (err) {
    return next(err);
  }
});

// GET /api/recipient/dashboard (Recipient)
router.get('/recipient/dashboard', authenticate, requireRole('recipient'), async (req, res, next) => {
  try {
    const shareDocs = await Share.find({ recipient_id: req.user.id }).sort({ created_at: -1 }).lean();
    const sharedWithMe = [];
    let activeLinks = 0;

    for (const s of shareDocs) {
      const f = await FileModel.findOne({ id: s.file_id }).lean();
      if (!f) continue;
      const o = await User.findOne({ id: s.owner_id }).select('full_name').lean();
      const status = computeShareStatus(s);
      if (status === 'active') activeLinks += 1;
      sharedWithMe.push({
        id: s.id,
        token: s.token,
        ownerId: s.owner_id,
        ownerName: o ? o.full_name : '',
        recipientId: s.recipient_id,
        recipientEmail: s.recipient_email,
        fileId: s.file_id,
        fileName: f.original_name,
        fileSize: f.size_bytes,
        label: s.label || '',
        message: s.message || '',
        hasPasscode: Boolean(s.passcode_hash),
        maxDownloads: s.max_downloads,
        downloadCount: s.download_count || 0,
        remainingDownloads:
          s.max_downloads != null ? Math.max(0, s.max_downloads - (s.download_count || 0)) : null,
        expiresAt: s.expires_at,
        status,
        accessStatus: status,
        createdAt: s.created_at,
      });
    }

    const [recentLogs, notifDocs] = await Promise.all([
      ActivityLog.find({ user_id: req.user.id }).sort({ created_at: -1 }).limit(40).lean(),
      Notification.find({ user_id: req.user.id }).sort({ created_at: -1 }).limit(30).lean(),
    ]);

    const downloadedFiles = [];
    for (const lg of recentLogs) {
      if (lg.action === 'recipient.download' && lg.status === 'success') {
        const f = lg.file_id ? await FileModel.findOne({ id: lg.file_id }).lean() : null;
        const o = f ? await User.findOne({ id: f.owner_id }).select('full_name').lean() : null;
        downloadedFiles.push({
          id: lg.id,
          fileId: lg.file_id,
          shareId: lg.share_id,
          fileName: lg.file_name || (f ? f.original_name : lg.detail),
          ownerName: o ? o.full_name : '',
          fileSize: f ? f.size_bytes : 0,
          downloadedAt: lg.created_at,
          ipAddress: lg.ip_address || '',
          detail: lg.detail || '',
        });
      }
    }

    return res.json({
      sharedWithMe,
      downloadedFiles,
      notifications: notifDocs.map(serializeNotification),
      stats: {
        totalShared: sharedWithMe.length,
        activeLinks,
        downloadsCompleted: downloadedFiles.length,
        expiredOrRevoked: sharedWithMe.length - activeLinks,
        unreadNotifications: notifDocs.filter((n) => !n.read).length,
      },
      recentLogs: recentLogs.map(serializeLog),
    });
  } catch (err) {
    return next(err);
  }
});

// Share Requests
router.get('/share-requests', authenticate, requireRole('owner'), async (req, res, next) => {
  try {
    const flt = { owner_id: req.user.id };
    const status = String(req.query.status || '').trim().toLowerCase();
    if (['pending', 'approved', 'denied'].includes(status)) flt.status = status;
    const docs = await ShareRequest.find(flt).sort({ created_at: -1 }).lean();
    return res.json({
      requests: docs.map((d) => ({
        id: d.id,
        fileId: d.file_id,
        fileName: d.file_name,
        ownerId: d.owner_id,
        requesterId: d.requester_id,
        requesterName: d.requester_name,
        requesterEmail: d.requester_email,
        message: d.message,
        status: d.status,
        responseNote: d.response_note,
        createdShareId: d.created_share_id,
        createdShareToken: d.created_share_token,
        createdAt: d.created_at,
        updatedAt: d.updated_at,
      })),
    });
  } catch (err) {
    return next(err);
  }
});

router.post('/share-requests', authenticate, requireRole('recipient'), async (req, res, next) => {
  try {
    const shareToken = String(req.body.shareToken || '').trim();
    const fileId = String(req.body.fileId || '').trim();
    let f = null;
    if (shareToken) {
      const s = await Share.findOne({ token: shareToken }).lean();
      if (s) f = await FileModel.findOne({ id: s.file_id }).lean();
    } else if (fileId) {
      f = await FileModel.findOne({ id: fileId }).lean();
    }
    if (!f) return res.status(404).json({ error: 'Requested file not found.' });

    const now = nowIso();
    const doc = await ShareRequest.create({
      id: `req-${crypto.randomBytes(6).toString('hex')}`,
      file_id: f.id,
      file_name: f.original_name,
      owner_id: f.owner_id,
      requester_id: req.user.id,
      requester_name: req.user.full_name,
      requester_email: req.user.email,
      message: String(req.body.message || 'Requesting access to this file.').trim().slice(0, 400),
      status: 'pending',
      created_at: now,
      updated_at: now,
    });
    await recordActivity({
      userId: f.owner_id,
      fileId: f.id,
      fileName: f.original_name,
      action: 'request.received',
      status: 'info',
      actorLabel: req.user.email,
      ipAddress: req.ip,
      detail: `${req.user.full_name} requested access to '${f.original_name}'.`,
    });
    await createNotification({
      userId: f.owner_id,
      type: 'info',
      title: 'New Access Request',
      message: `${req.user.full_name} requested access to '${f.original_name}'.`,
      relatedFileId: f.id,
    });
    return res.status(201).json({ request: doc });
  } catch (err) {
    return next(err);
  }
});

router.post('/share-requests/:id/approve', authenticate, requireRole('owner'), async (req, res, next) => {
  try {
    const rq = await ShareRequest.findOne({ id: req.params.id, owner_id: req.user.id });
    if (!rq) return res.status(404).json({ error: 'Share request not found.' });
    if (rq.status !== 'pending') return res.status(400).json({ error: `Already ${rq.status}.` });

    const f = await FileModel.findOne({ id: rq.file_id }).lean();
    if (!f) return res.status(404).json({ error: 'File no longer exists.' });

    const hours = Math.max(1, Math.min(Number(req.body.expiresInHours || 24), 24 * 365));
    const maxDownloads = Math.max(1, Math.min(Number(req.body.maxDownloads || 3), 1000));
    const expiresAt = new Date(Date.now() + hours * 3600000).toISOString().replace(/\.\d{3}Z$/, 'Z');
    const now = nowIso();
    const shareId = `shr-${crypto.randomBytes(6).toString('hex')}`;
    const token = crypto.randomBytes(32).toString('base64url');

    const share = await Share.create({
      id: shareId,
      token,
      owner_id: req.user.id,
      recipient_id: rq.requester_id,
      recipient_name: rq.requester_name,
      recipient_email: rq.requester_email,
      file_id: f.id,
      label: `Approved for ${rq.requester_name}`,
      message: 'Access approved by file owner.',
      max_downloads: maxDownloads,
      download_count: 0,
      expires_at: expiresAt,
      access_status: 'active',
      revoked: false,
      created_at: now,
    });

    rq.status = 'approved';
    rq.response_note = 'Approved and added to Recipient Dashboard.';
    rq.created_share_id = shareId;
    rq.created_share_token = token;
    rq.updated_at = now;
    await rq.save();

    await recordActivity({
      userId: req.user.id,
      fileId: f.id,
      fileName: f.original_name,
      shareId,
      action: 'request.approve',
      status: 'success',
      actorLabel: req.user.username,
      ipAddress: req.ip,
      detail: `Approved request from ${rq.requester_email} for '${f.original_name}'.`,
    });
    await createNotification({
      userId: rq.requester_id,
      type: 'success',
      title: 'Access Request Approved',
      message: `${req.user.full_name} approved your request for '${f.original_name}'.`,
      relatedFileId: f.id,
      relatedShareId: shareId,
    });

    return res.json({ request: rq, share });
  } catch (err) {
    return next(err);
  }
});

router.post('/share-requests/:id/deny', authenticate, requireRole('owner'), async (req, res, next) => {
  try {
    const rq = await ShareRequest.findOne({ id: req.params.id, owner_id: req.user.id });
    if (!rq) return res.status(404).json({ error: 'Share request not found.' });
    if (rq.status !== 'pending') return res.status(400).json({ error: `Already ${rq.status}.` });

    rq.status = 'denied';
    rq.response_note = String(req.body.responseNote || 'Declined by file owner.').trim().slice(0, 200);
    rq.updated_at = nowIso();
    await rq.save();

    await recordActivity({
      userId: req.user.id,
      fileId: rq.file_id,
      fileName: rq.file_name,
      action: 'request.deny',
      status: 'blocked',
      actorLabel: req.user.username,
      ipAddress: req.ip,
      detail: `Denied access request from ${rq.requester_email} for '${rq.file_name}'.`,
    });
    await createNotification({
      userId: rq.requester_id,
      type: 'danger',
      title: 'Access Request Denied',
      message: `Your request for '${rq.file_name}' was declined.`,
      relatedFileId: rq.file_id,
    });

    return res.json({ request: rq });
  } catch (err) {
    return next(err);
  }
});

// POST /api/contact
router.post('/contact', async (req, res, next) => {
  try {
    const name = String(req.body.name || '').trim();
    const email = String(req.body.email || '').trim().toLowerCase();
    const subject = String(req.body.subject || 'General Inquiry').trim();
    const message = String(req.body.message || '').trim();

    if (name.length < 2) return res.status(400).json({ error: 'Please provide your name.' });
    if (!EMAIL_RE.test(email)) return res.status(400).json({ error: 'Please provide a valid email address.' });
    if (message.length < 10) return res.status(400).json({ error: 'Message must be at least 10 characters.' });

    const id = `msg-${crypto.randomBytes(5).toString('hex')}`;
    await ContactMessage.create({ id, name, email, subject, message, created_at: nowIso() });
    return res.status(201).json({
      ok: true,
      ticketId: id,
      message: 'Thank you for contacting SecureShare. Our security team will respond within 1 business day.',
    });
  } catch (err) {
    return next(err);
  }
});

module.exports = router;
