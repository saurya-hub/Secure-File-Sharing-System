const mongoose = require('mongoose');

const fileSchema = new mongoose.Schema(
  {
    id: { type: String, required: true, unique: true, index: true },
    owner_id: { type: String, required: true, index: true },
    original_name: { type: String, required: true, maxlength: 200 },
    mime_type: { type: String, required: true, maxlength: 120 },
    extension: { type: String, default: '' },
    size_bytes: { type: Number, required: true, min: 1 },
    encrypted_size: { type: Number, required: true, min: 1 },
    storage_name: { type: String, required: true, unique: true },
    iv_b64: { type: String, default: '' },
    iv_hex: { type: String, default: '' },
    auth_tag_hex: { type: String, default: '' },
    checksum_sha256: { type: String, required: true },
    encryption_algo: { type: String, default: 'AES-256-GCM' },
    client_encrypted: { type: Boolean, default: false },
    created_at: { type: String, required: true },
  },
  { collection: 'files', versionKey: false }
);

fileSchema.index({ owner_id: 1, created_at: -1 });

module.exports = mongoose.model('File', fileSchema);
