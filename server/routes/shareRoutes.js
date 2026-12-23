const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const express = require('express');
const bcrypt = require('bcryptjs');
const FileModel = require('../models/File');
const Share = require('../models/Share');
const User = require('../models/User');
const { authenticate, requireRole } = require('../middleware/auth');
const { decryptBuffer } = require('../utils/encryption');
const { createNotification, nowIso, recordActivity } = require('../utils/logger');

const router = express.Router();
const ENCRYPTED_STORAGE_DIR = path.join(__dirname, '..', 'uploads', 'encrypted');

function computeStatus(doc) {
  if (doc.revoked) return 'revoked';
  if (doc.expires_at && new Date(doc.expires_at).getTime() <= Date.now()) return 'expired';
  if (doc.max_downloads != null && (doc.download_count || 0) >= doc.max_downloads) {
    return 'limit_reached';
  }
  return 'active';
}

function serializeShare(doc, fileDoc = null, ownerDoc = null) {
  const status = computeStatus(doc);
  return {
    id: doc.id,
    token: doc.token,
    ownerId: doc.owner_id,
    ownerName: ownerDoc ? ownerDoc.full_name : '',
    recipientId: doc.recipient_id,
    recipientName: doc.recipient_name || '',
    recipientEmail: doc.recipient_email,
    fileId: doc.file_id,
    fileName: fileDoc ? fileDoc.original_name : '',
    fileSize: fileDoc ? fileDoc.size_bytes : 0,
    mimeType: fileDoc ? fileDoc.mime_type : '',
    encryptionAlgo: fileDoc ? fileDoc.encryption_algo : 'AES-256-GCM',
    clientEncrypted: fileDoc ? Boolean(fileDoc.client_encrypted) : false,
    label: doc.label || '',
    message: doc.message || '',
    hasPasscode: Boolean(doc.passcode_hash),
    maxDownloads: doc.max_downloads,
    downloadCount: doc.download_count || 0,
    remainingDownloads:
      doc.max_downloads != null ? Math.max(0, doc.max_downloads - (doc.download_count || 0)) : null,
    expiresAt: doc.expires_at,
    revoked: Boolean(doc.revoked),
    revokedAt: doc.revoked_at || null,
    accessStatus: status,
    status,
    createdAt: doc.created_at,
  };
}

// GET /api/users/recipients (Owner only)
router.get('/users/recipients', authenticate, requireRole('owner'), async (_req, res, next) => {
  try {
    const docs = await User.find({ role: 'recipient' })
      .select('id full_name username email -_id')
      .sort({ email: 1 })
      .lean();
    return res.json({
      recipients: docs.map((d) => ({
        id: d.id,
        fullName: d.full_name,
        username: d.username,
        email: d.email,
      })),
    });
  } catch (err) {
    return next(err);
  }
});

// POST /api/shares (canonical) and POST /api/files/:id/share (alias)
async function createShareHandler(req, res, next) {
  try {
    const targetFileId = String(req.body.fileId || req.params.id || '').trim();
    const fileDoc = await FileModel.findOne({ id: targetFileId, owner_id: req.user.id }).lean();
    if (!fileDoc) {
      return res.status(404).json({ error: 'File not found or you do not own this file.' });
    }

    const recipientId = String(req.body.recipientId || '').trim();
    const recipientEmail = String(req.body.recipientEmail || '').trim().toLowerCase();

    let recipientDoc = null;
    if (recipientId) {
      recipientDoc = await User.findOne({ id: recipientId, role: 'recipient' }).lean();
    } else if (recipientEmail) {
      recipientDoc = await User.findOne({ email: recipientEmail, role: 'recipient' }).lean();
    } else {
      return res.status(400).json({ error: 'Please select a registered recipient email address.' });
    }

    if (!recipientDoc) {
      return res.status(404).json({
        error: 'No registered Recipient account found for that email address.',
        code: 'recipient_not_found',
      });
    }

    const maxDownloads = Number(req.body.maxDownloads);
    if (!Number.isInteger(maxDownloads) || maxDownloads < 1 || maxDownloads > 10000) {
      return res.status(400).json({ error: 'Maximum download limit must be an integer between 1 and 10,000.' });
    }

    const expiresDate = req.body.expiresAt ? new Date(req.body.expiresAt) : null;
    if (!expiresDate || Number.isNaN(expiresDate.getTime()) || expiresDate.getTime() <= Date.now()) {
      return res.status(400).json({ error: 'Expiry date and time must be a valid future timestamp.' });
    }

    const message = String(req.body.message || '').trim().slice(0, 500);
    const label = String(req.body.label || '').trim().slice(0, 80);
    const passcode = String(req.body.passcode || '').trim();
    let passcodeHash = null;
    if (passcode) {
      if (passcode.length < 4) {
        return res.status(400).json({ error: 'Optional passcode must be at least 4 characters.' });
      }
      passcodeHash = await bcrypt.hash(passcode, 10);
    }

    const shareId = `shr-${crypto.randomBytes(6).toString('hex')}`;
    const token = crypto.randomBytes(32).toString('base64url');
    const expiresAtIso = expiresDate.toISOString().replace(/\.\d{3}Z$/, 'Z');

    const doc = await Share.create({
      id: shareId,
      token,
      owner_id: req.user.id,
      recipient_id: recipientDoc.id,
      recipient_name: recipientDoc.full_name,
      recipient_email: recipientDoc.email,
      file_id: fileDoc.id,
      label,
      message,
      passcode_hash: passcodeHash,
      max_downloads: maxDownloads,
      download_count: 0,
      expires_at: expiresAtIso,
      access_status: 'active',
      revoked: false,
      revoked_at: null,
      created_at: nowIso(),
    });

    await recordActivity({
      userId: req.user.id,
      fileId: fileDoc.id,
      fileName: fileDoc.original_name,
      shareId,
      action: 'share.create',
      status: 'success',
      actorLabel: req.user.username,
      ipAddress: req.ip,
      detail: `Shared '${fileDoc.original_name}' exclusively with ${recipientDoc.email} (expires ${expiresAtIso}, limit ${maxDownloads}).`,
    });

    await createNotification({
      userId: recipientDoc.id,
      type: 'info',
      title: 'New File Shared With You',
      message: `${req.user.full_name} shared '${fileDoc.original_name}' with you.`,
      relatedFileId: fileDoc.id,
      relatedShareId: shareId,
    });

    return res.status(201).json({ share: serializeShare(doc, fileDoc, req.user) });
  } catch (err) {
    return next(err);
  }
}

router.post('/shares', authenticate, requireRole('owner'), createShareHandler);
router.post('/files/:id/share', authenticate, requireRole('owner'), createShareHandler);

// GET /api/shares/sent (canonical) and GET /api/shares (alias)
async function listSentSharesHandler(req, res, next) {
  try {
    const docs = await Share.find({ owner_id: req.user.id }).sort({ created_at: -1 }).lean();
    const result = [];
    for (const s of docs) {
      const f = await FileModel.findOne({ id: s.file_id }).lean();
      result.push(serializeShare(s, f, req.user));
    }
    return res.json({ shares: result });
  } catch (err) {
    return next(err);
  }
}

router.get('/shares/sent', authenticate, requireRole('owner'), listSentSharesHandler);
router.get('/shares', authenticate, requireRole('owner'), listSentSharesHandler);

// GET /api/shares/received (canonical Recipient inbox)
router.get('/shares/received', authenticate, requireRole('recipient'), async (req, res, next) => {
  try {
    const docs = await Share.find({ recipient_id: req.user.id }).sort({ created_at: -1 }).lean();
    const result = [];
    for (const s of docs) {
      const f = await FileModel.findOne({ id: s.file_id }).lean();
      if (!f) continue;
      const o = await User.findOne({ id: s.owner_id }).select('full_name').lean();
      result.push(serializeShare(s, f, o));
    }
    return res.json({ shares: result });
  } catch (err) {
    return next(err);
  }
});

// POST /api/shares/:id/revoke
router.post('/shares/:id/revoke', authenticate, requireRole('owner'), async (req, res, next) => {
  try {
    const doc = await Share.findOne({ id: req.params.id, owner_id: req.user.id });
    if (!doc) return res.status(404).json({ error: 'Share link not found.' });

    const f = await FileModel.findOne({ id: doc.file_id }).lean();
    if (!doc.revoked) {
      doc.revoked = true;
      doc.access_status = 'revoked';
      doc.revoked_at = nowIso();
      await doc.save();

      await recordActivity({
        userId: req.user.id,
        fileId: doc.file_id,
        fileName: f ? f.original_name : '',
        shareId: doc.id,
        action: 'share.revoke',
        status: 'info',
        actorLabel: req.user.username,
        ipAddress: req.ip,
        detail: `Revoked access to '${f ? f.original_name : 'file'}' for ${doc.recipient_email}.`,
      });
      await createNotification({
        userId: doc.recipient_id,
        type: 'danger',
        title: 'Access Revoked',
        message: `${req.user.full_name} revoked access to '${f ? f.original_name : 'a shared file'}'.`,
        relatedFileId: doc.file_id,
        relatedShareId: doc.id,
      });
    }
    return res.json({ share: serializeShare(doc, f, req.user) });
  } catch (err) {
    return next(err);
  }
});

// POST /api/files/:id/revoke-all
router.post('/files/:id/revoke-all', authenticate, requireRole('owner'), async (req, res, next) => {
  try {
    const f = await FileModel.findOne({ id: req.params.id, owner_id: req.user.id }).lean();
    if (!f) return res.status(404).json({ error: 'File not found.' });

    const r = await Share.updateMany(
      { file_id: f.id, owner_id: req.user.id, revoked: false },
      { $set: { revoked: true, access_status: 'revoked', revoked_at: nowIso() } }
    );
    await recordActivity({
      userId: req.user.id,
      fileId: f.id,
      fileName: f.original_name,
      action: 'file.revoke_all',
      status: 'info',
      actorLabel: req.user.username,
      ipAddress: req.ip,
      detail: `Revoked ${r.modifiedCount || 0} active share link(s) for '${f.original_name}'.`,
    });
    return res.json({ ok: true, fileId: f.id, revokedCount: r.modifiedCount || 0 });
  } catch (err) {
    return next(err);
  }
});

// GET /api/s/:token (strictly JWT + authorized recipient or owner)
router.get('/s/:token', authenticate, async (req, res, next) => {
  try {
    const s = await Share.findOne({ token: req.params.token }).lean();
    if (!s) return res.status(404).json({ error: 'This share link does not exist.' });
    const f = await FileModel.findOne({ id: s.file_id }).lean();
    if (!f) return res.status(404).json({ error: 'The shared file has been removed.' });

    const isOwner = req.user.id === s.owner_id;
    const isRecipient = req.user.id === s.recipient_id;
    if (!isOwner && !isRecipient) {
      await recordActivity({
        userId: s.owner_id,
        fileId: f.id,
        fileName: f.original_name,
        shareId: s.id,
        action: 'share.unauthorized',
        status: 'blocked',
        actorLabel: req.user.email,
        ipAddress: req.ip,
        detail: `Blocked unauthorized user '${req.user.email}' from accessing '${f.original_name}'.`,
      });
      return res.status(403).json({
        error: 'Access denied. This secure link is restricted to the designated recipient only.',
        code: 'recipient_mismatch',
      });
    }

    const ownerDoc = await User.findOne({ id: s.owner_id }).select('full_name').lean();
    const payload = serializeShare(s, f, ownerDoc);
    payload.canDownload = isRecipient && payload.status === 'active';
    return res.json({ share: payload });
  } catch (err) {
    return next(err);
  }
});

// Shared download verification logic for both GET /api/download/:token and POST /api/s/:token/download
async function verifyAndFulfillDownload(req, res, next, { rawStream }) {
  try {
    const s = await Share.findOne({ token: req.params.token });
    if (!s) return res.status(404).json({ error: 'This share link does not exist.' });
    const f = await FileModel.findOne({ id: s.file_id }).lean();
    if (!f) return res.status(404).json({ error: 'The shared file is no longer available.' });

    if (req.user.id !== s.recipient_id) {
      await recordActivity({
        userId: s.owner_id,
        fileId: f.id,
        fileName: f.original_name,
        shareId: s.id,
        action: 'share.unauthorized',
        status: 'blocked',
        actorLabel: req.user.email,
        ipAddress: req.ip,
        detail: `Blocked unauthorized download by '${req.user.email}' on '${f.original_name}'.`,
      });
      return res.status(403).json({
        error: 'Access denied. Only the designated recipient can download this file.',
        code: 'recipient_mismatch',
      });
    }

    const status = computeStatus(s);
    if (status !== 'active') {
      if (s.access_status !== status) {
        s.access_status = status;
        await s.save();
      }
      const msgs = {
        revoked: 'Access to this file has been revoked by the owner.',
        expired: 'This share link has expired.',
        limit_reached: 'This share link has reached its maximum download limit.',
      };
      await recordActivity({
        userId: s.owner_id,
        fileId: f.id,
        fileName: f.original_name,
        shareId: s.id,
        action: 'share.blocked',
        status: 'blocked',
        actorLabel: req.user.username,
        ipAddress: req.ip,
        detail: `Blocked download on '${f.original_name}' (${status}).`,
      });
      return res.status(403).json({ error: msgs[status] || 'Access denied.', code: status });
    }

    if (s.passcode_hash) {
      const candidate = rawStream ? String(req.headers['x-share-passcode'] || '') : String(req.body?.passcode || '');
      const ok = candidate ? await bcrypt.compare(candidate, s.passcode_hash) : false;
      if (!ok) {
        await recordActivity({
          userId: s.owner_id,
          fileId: f.id,
          fileName: f.original_name,
          shareId: s.id,
          action: 'share.blocked',
          status: 'blocked',
          actorLabel: req.user.username,
          ipAddress: req.ip,
          detail: `Invalid passcode attempt on '${f.original_name}'.`,
        });
        return res.status(403).json({ error: 'Incorrect passcode.', code: 'invalid_passcode' });
      }
    }

    const blobPath = path.join(ENCRYPTED_STORAGE_DIR, f.storage_name);
    if (!fs.existsSync(blobPath)) {
      return res.status(404).json({ error: 'Encrypted file blob is missing.' });
    }

    const updatedShare = await Share.findOneAndUpdate(
      { id: s.id, revoked: false, download_count: { $lt: s.max_downloads } },
      { $inc: { download_count: 1 } },
      { new: true }
    );
    if (!updatedShare) {
      return res.status(403).json({
        error: 'Download limit reached or access revoked.',
        code: 'limit_reached',
      });
    }
    if (updatedShare.download_count >= updatedShare.max_downloads) {
      updatedShare.access_status = 'limit_reached';
      await updatedShare.save();
    }

    const cipherBuf = await fs.promises.readFile(blobPath);
    const plainBuf = f.client_encrypted ? cipherBuf : decryptBuffer(cipherBuf, f.iv_hex, f.auth_tag_hex);

    await recordActivity({
      userId: s.owner_id,
      fileId: f.id,
      fileName: f.original_name,
      shareId: s.id,
      action: 'share.download',
      status: 'success',
      actorLabel: req.user.username,
      ipAddress: req.ip,
      detail: `Authorized download #${updatedShare.download_count} of '${f.original_name}' by ${req.user.email}.`,
    });
    await recordActivity({
      userId: req.user.id,
      fileId: f.id,
      fileName: f.original_name,
      shareId: s.id,
      action: 'recipient.download',
      status: 'success',
      actorLabel: req.user.username,
      ipAddress: req.ip,
      detail: `Downloaded shared file '${f.original_name}'.`,
    });

    if (rawStream) {
      const safeName = path.basename(f.original_name || 'download').replace(/["\r\n]/g, '_');
      res.setHeader('Content-Type', f.client_encrypted ? 'application/octet-stream' : f.mime_type || 'application/octet-stream');
      res.setHeader('Content-Disposition', `attachment; filename="${safeName}"`);
      return res.send(plainBuf);
    }

    if (f.client_encrypted) {
      return res.json({
        fileName: f.original_name,
        mimeType: f.mime_type,
        sizeBytes: f.size_bytes,
        iv: f.iv_b64 || '',
        clientEncrypted: true,
        downloadCount: updatedShare.download_count,
        maxDownloads: updatedShare.max_downloads,
        encryptedDataBase64: cipherBuf.toString('base64'),
      });
    }

    return res.json({
      fileName: f.original_name,
      mimeType: f.mime_type,
      sizeBytes: f.size_bytes,
      clientEncrypted: false,
      decrypted: true,
      downloadCount: updatedShare.download_count,
      maxDownloads: updatedShare.max_downloads,
      dataBase64: plainBuf.toString('base64'),
    });
  } catch (err) {
    return next(err);
  }
}

router.get('/download/:token', authenticate, (req, res, next) =>
  verifyAndFulfillDownload(req, res, next, { rawStream: true })
);
router.post('/s/:token/download', authenticate, (req, res, next) =>
  verifyAndFulfillDownload(req, res, next, { rawStream: false })
);

module.exports = router;
