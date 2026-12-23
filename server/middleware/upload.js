/**
 * Multer middleware with strict server-side file type & size validation.
 * Uses memoryStorage so plaintext files are NEVER written to disk before AES-256-GCM encryption.
 */
const path = require('path');
const multer = require('multer');

const MAX_FILE_SIZE_MB = Number(process.env.MAX_FILE_SIZE_MB || 25);
const MAX_FILE_SIZE_BYTES = MAX_FILE_SIZE_MB * 1024 * 1024;
const MAX_FILES_PER_REQUEST = Number(process.env.MAX_FILES_PER_REQUEST || 10);

const ALLOWED_EXTENSIONS = new Set([
  '.pdf',
  '.txt',
  '.csv',
  '.json',
  '.png',
  '.jpg',
  '.jpeg',
  '.webp',
  '.gif',
  '.doc',
  '.docx',
  '.xls',
  '.xlsx',
  '.ppt',
  '.pptx',
  '.zip',
]);

const ALLOWED_MIME_TYPES = new Set([
  'application/pdf',
  'text/plain',
  'text/csv',
  'application/json',
  'image/png',
  'image/jpeg',
  'image/webp',
  'image/gif',
  'application/msword',
  'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  'application/vnd.ms-excel',
  'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
  'application/vnd.ms-powerpoint',
  'application/vnd.openxmlformats-officedocument.presentationml.presentation',
  'application/zip',
  'application/x-zip-compressed',
]);

const BLOCKED_EXTENSIONS = new Set([
  '.exe',
  '.bat',
  '.cmd',
  '.sh',
  '.ps1',
  '.js',
  '.mjs',
  '.cjs',
  '.php',
  '.py',
  '.rb',
  '.jar',
  '.dll',
  '.msi',
  '.html',
  '.htm',
  '.svg',
]);

const storage = multer.memoryStorage();

function fileFilter(_req, file, cb) {
  const ext = path.extname(file.originalname || '').toLowerCase();
  const mime = (file.mimetype || '').toLowerCase();

  if (!ext || BLOCKED_EXTENSIONS.has(ext)) {
    const err = new Error(
      `File type "${ext || 'unknown'}" is blocked for security reasons.`
    );
    err.statusCode = 400;
    err.code = 'invalid_file_type';
    return cb(err, false);
  }

  if (!ALLOWED_EXTENSIONS.has(ext)) {
    const err = new Error(
      `Unsupported file extension "${ext}". Allowed: ${Array.from(ALLOWED_EXTENSIONS).join(', ')}.`
    );
    err.statusCode = 400;
    err.code = 'invalid_file_type';
    return cb(err, false);
  }

  // Some browsers send application/octet-stream for .csv/.zip/.docx; require allowlisted mime otherwise.
  if (mime && mime !== 'application/octet-stream' && !ALLOWED_MIME_TYPES.has(mime)) {
    const err = new Error(
      `Unsupported MIME type "${mime}" for file "${file.originalname}".`
    );
    err.statusCode = 400;
    err.code = 'invalid_mime_type';
    return cb(err, false);
  }

  return cb(null, true);
}

const multerInstance = multer({
  storage,
  fileFilter,
  limits: {
    fileSize: MAX_FILE_SIZE_BYTES,
    files: MAX_FILES_PER_REQUEST,
  },
});

/**
 * Wraps multer.array('files') so validation & limit errors return clean JSON.
 */
function handleMultipartUpload(req, res, next) {
  multerInstance.array('files', MAX_FILES_PER_REQUEST)(req, res, (err) => {
    if (!err) return next();

    if (err instanceof multer.MulterError) {
      if (err.code === 'LIMIT_FILE_SIZE') {
        return res.status(413).json({
          error: `File exceeds the maximum allowed size of ${MAX_FILE_SIZE_MB} MB.`,
          code: 'file_too_large',
        });
      }
      if (err.code === 'LIMIT_FILE_COUNT') {
        return res.status(400).json({
          error: `Too many files. You can upload at most ${MAX_FILES_PER_REQUEST} files per request.`,
          code: 'too_many_files',
        });
      }
      return res.status(400).json({ error: err.message, code: err.code || 'upload_error' });
    }

    return res.status(err.statusCode || 400).json({
      error: err.message || 'Invalid file upload.',
      code: err.code || 'invalid_file',
    });
  });
}

module.exports = {
  handleMultipartUpload,
  MAX_FILE_SIZE_MB,
  MAX_FILES_PER_REQUEST,
  ALLOWED_EXTENSIONS: Array.from(ALLOWED_EXTENSIONS),
};
