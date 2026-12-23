const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const express = require('express');
const FileModel = require('../models/File');
const Share = require('../models/Share');
const { AccessLog } = require('../models/Security');
const { recordActivity } = require('../utils/logger');
const { authenticate, requireRole } = require('../middleware/auth');
const {
  ALLOWED_EXTENSIONS,
  MAX_FILES_PER_REQUEST,
  MAX_FILE_SIZE_MB,
  handleMultipartUpload,
} = require('../middleware/upload');
const { decryptBuffer, encryptBuffer } = require('../utils/encryption');

const router = express.Router();
const ENCRYPTED_STORAGE_DIR = path.join(__dirname, '..', 'uploads', 'encrypted');
fs.mkdirSync(ENCRYPTED_STORAGE_DIR, { recursive: true });

function sanitizeFilename(name) {
  const cleaned = path.basename(String(name || 'untitled')).replace(/[\r\n\t\x00/\\]+/g, '_').trim();
  return cleaned.slice(0, 200) || 'untitled';
}

function computeShareStatus(s) {
  if (s.revoked) return 'revoked';
  if (s.expires_at && new Date(s.expires_at).getTime() <= Date.now()) return 'expired';
  if (s.max_downloads != null && (s.download_count || 0) >= s.max_downloads) return 'limit_reached';
  return 'active';
}

function serializeFile(doc, { activeShares = 0, totalShares = 0, totalDownloads = 0 } = {}) {
  const sharedStatus = activeShares > 0 ? 'shared' : totalShares > 0 ? 'revoked' : 'private';
  return {
    id: doc.id,
    name: doc.original_name,
    mimeType: doc.mime_type,
    extension: doc.extension || path.extname(doc.original_name || '').toLowerCase(),
    sizeBytes: doc.size_bytes,
    encryptedSize: doc.encrypted_size,
    iv: doc.iv_hex || doc.iv_b64 || '',
    checksum: doc.checksum_sha256,
    encryptionAlgo: doc.encryption_algo || 'AES-256-GCM',
    clientEncrypted: Boolean(doc.client_encrypted),
    createdAt: doc.created_at,
    activeShares,
    totalShares,
    totalDownloads,
    sharedStatus,
  };
}

/**
 * GET /api/files/upload-policy
 * Exposes active server-side validation rules to the frontend UI.
 */
router.get('/upload-policy', authenticate, (_req, res) => {
  res.json({
    maxFileSizeMb: MAX_FILE_SIZE_MB,
    maxFilesPerRequest: MAX_FILES_PER_REQUEST,
    allowedExtensions: ALLOWED_EXTENSIONS,
    encryption: 'AES-256-GCM',
  });
});

/**
 * POST /api/files/upload
 * Owner-only multipart upload via Multer -> AES-256-GCM encryption -> disk storage -> MongoDB metadata.
 */
router.post(
  '/upload',
  authenticate,
  requireRole('owner'),
  handleMultipartUpload,
  async (req, res) => {
    const uploadedFiles = req.files || [];
    if (uploadedFiles.length === 0) {
      return res.status(400).json({
        error: 'No valid files received. Please attach one or more allowed files using field "files".',
        code: 'no_files',
      });
    }

    const savedRecords = [];
    const writtenPaths = [];

    try {
      for (const file of uploadedFiles) {
        if (!file.buffer || file.buffer.length === 0) {
          throw Object.assign(new Error(`File "${file.originalname}" is empty and was rejected.`), {
            statusCode: 400,
            code: 'empty_file',
          });
        }

        const safeName = sanitizeFilename(file.originalname);
        const ext = path.extname(safeName).toLowerCase();
        const { ciphertext, ivHex, authTagHex, checksumSha256 } = encryptBuffer(file.buffer);

        const fileId = `fil-${crypto.randomBytes(6).toString('hex')}`;
        const storageName = `${crypto.randomBytes(16).toString('hex')}.enc`;
        const destPath = path.join(ENCRYPTED_STORAGE_DIR, storageName);

        await fs.promises.writeFile(destPath, ciphertext);
        writtenPaths.push(destPath);

        const now = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
        const doc = await FileModel.create({
          id: fileId,
          owner_id: req.user.id,
          original_name: safeName,
          mime_type: file.mimetype || 'application/octet-stream',
          extension: ext,
          size_bytes: file.size,
          encrypted_size: ciphertext.length,
          storage_name: storageName,
          iv_hex: ivHex,
          auth_tag_hex: authTagHex,
          checksum_sha256: checksumSha256,
          encryption_algo: 'AES-256-GCM',
          client_encrypted: false,
          created_at: now,
        });

        await recordActivity({
          userId: req.user.id,
          fileId,
          fileName: safeName,
          action: 'file.upload',
          status: 'success',
          actorLabel: req.user.username,
          ipAddress: req.ip || req.socket.remoteAddress || '',
          detail: `Encrypted with AES-256-GCM and uploaded '${safeName}' (${file.size} bytes).`,
        });

        savedRecords.push(serializeFile(doc));
      }

      return res.status(201).json({
        ok: true,
        count: savedRecords.length,
        file: savedRecords[0],
        files: savedRecords,
        message: `${savedRecords.length} file(s) validated, encrypted with AES-256-GCM, and stored securely.`,
      });
    } catch (err) {
      // Roll back encrypted blobs written during this failed request.
      for (const p of writtenPaths) {
        fs.unlink(p, () => {});
      }
      return res.status(err.statusCode || 500).json({
        error: err.message || 'Failed to encrypt and store uploaded file(s).',
        code: err.code || 'upload_failed',
      });
    }
  }
);

/**
 * GET /api/files
 * List authenticated Owner's encrypted file metadata from MongoDB.
 */
router.get('/', authenticate, requireRole('owner'), async (req, res, next) => {
  try {
    const docs = await FileModel.find({ owner_id: req.user.id }).sort({ created_at: -1 }).lean();
    const result = [];
    for (const d of docs) {
      const fShares = await Share.find({ file_id: d.id }).lean();
      const activeShares = fShares.filter((s) => computeShareStatus(s) === 'active').length;
      const totalDownloads = fShares.reduce((acc, s) => acc + (s.download_count || 0), 0);
      result.push(serializeFile(d, { activeShares, totalShares: fShares.length, totalDownloads }));
    }
    return res.json({ files: result });
  } catch (err) {
    return next(err);
  }
});

/**
 * GET /api/files/:id
 * Owner-only single file metadata and share summary.
 */
router.get('/:id', authenticate, requireRole('owner'), async (req, res, next) => {
  try {
    const doc = await FileModel.findOne({ id: req.params.id, owner_id: req.user.id }).lean();
    if (!doc) {
      return res.status(404).json({ error: 'File not found.', code: 'not_found' });
    }
    const fShares = await Share.find({ file_id: doc.id }).sort({ created_at: -1 }).lean();
    const activeShares = fShares.filter((s) => computeShareStatus(s) === 'active').length;
    const totalDownloads = fShares.reduce((acc, s) => acc + (s.download_count || 0), 0);
    return res.json({
      file: serializeFile(doc, { activeShares, totalShares: fShares.length, totalDownloads }),
      shares: fShares.map((s) => ({
        id: s.id,
        recipientEmail: s.recipient_email,
        status: computeShareStatus(s),
        downloadCount: s.download_count || 0,
        maxDownloads: s.max_downloads,
        expiresAt: s.expires_at,
      })),
    });
  } catch (err) {
    return next(err);
  }
});

/**
 * GET /api/files/:id/download
 * Owner-only download: reads encrypted blob, decrypts with AES-256-GCM, verifies auth tag.
 */
router.get('/:id/download', authenticate, requireRole('owner'), async (req, res, next) => {
  try {
    const doc = await FileModel.findOne({ id: req.params.id, owner_id: req.user.id }).lean();
    if (!doc) {
      return res.status(404).json({ error: 'File not found.', code: 'not_found' });
    }

    const blobPath = path.join(ENCRYPTED_STORAGE_DIR, doc.storage_name);
    if (!fs.existsSync(blobPath)) {
      return res.status(404).json({ error: 'Encrypted file blob is missing.', code: 'blob_missing' });
    }

    const cipherBuf = await fs.promises.readFile(blobPath);

    if (doc.client_encrypted) {
      return res.json({
        file: serializeFile(doc),
        decrypted: false,
        encryptedDataBase64: cipherBuf.toString('base64'),
      });
    }

    const plainBuf = decryptBuffer(cipherBuf, doc.iv_hex, doc.auth_tag_hex);
    await recordActivity({
      userId: req.user.id,
      fileId: doc.id,
      fileName: doc.original_name,
      action: 'file.download',
      status: 'success',
      actorLabel: req.user.username,
      ipAddress: req.ip || '',
      detail: `Decrypted and downloaded '${doc.original_name}'.`,
    });

    if (req.query.raw === '1') {
      res.setHeader('Content-Type', doc.mime_type || 'application/octet-stream');
      res.setHeader('Content-Disposition', `attachment; filename="${sanitizeFilename(doc.original_name)}"`);
      return res.send(plainBuf);
    }

    return res.json({
      file: serializeFile(doc),
      decrypted: true,
      dataBase64: plainBuf.toString('base64'),
    });
  } catch (err) {
    return next(err);
  }
});

/**
 * DELETE /api/files/:id
 * Owner-only permanent deletion of encrypted file blob & MongoDB metadata.
 */
router.delete('/:id', authenticate, requireRole('owner'), async (req, res, next) => {
  try {
    const doc = await FileModel.findOne({ id: req.params.id, owner_id: req.user.id }).lean();
    if (!doc) {
      return res.status(404).json({ error: 'File not found.', code: 'not_found' });
    }

    const blobPath = path.join(ENCRYPTED_STORAGE_DIR, doc.storage_name);
    if (fs.existsSync(blobPath)) {
      await fs.promises.unlink(blobPath);
    }
    await FileModel.deleteOne({ id: doc.id });
    await Share.deleteMany({ file_id: doc.id });
    await recordActivity({
      userId: req.user.id,
      fileId: doc.id,
      fileName: doc.original_name,
      action: 'file.delete',
      status: 'info',
      actorLabel: req.user.username,
      ipAddress: req.ip || '',
      detail: `Permanently deleted '${doc.original_name}' and removed associated shares.`,
    });
    return res.json({ ok: true, deletedId: doc.id });
  } catch (err) {
    return next(err);
  }
});

module.exports = router;
