const mongoose = require('mongoose');

const shareLinkSchema = new mongoose.Schema(
  {
    id: { type: String, required: true, unique: true, index: true },
    token: { type: String, required: true, unique: true, index: true },
    owner_id: { type: String, required: true, index: true },
    recipient_id: { type: String, required: true, index: true },
    recipient_name: { type: String, default: '' },
    recipient_email: { type: String, required: true, lowercase: true, trim: true, index: true },
    file_id: { type: String, required: true, index: true },
    label: { type: String, default: '', maxlength: 80 },
    message: { type: String, default: '', maxlength: 500 },
    passcode_hash: { type: String, default: null },
    max_downloads: { type: Number, required: true, min: 1, max: 10000 },
    download_count: { type: Number, default: 0, min: 0 },
    expires_at: { type: String, required: true },
    access_status: {
      type: String,
      enum: ['active', 'expired', 'limit_reached', 'revoked'],
      default: 'active',
    },
    revoked: { type: Boolean, default: false },
    revoked_at: { type: String, default: null },
    created_at: { type: String, required: true },
  },
  { collection: 'share_links', versionKey: false }
);

shareLinkSchema.index({ owner_id: 1, created_at: -1 });
shareLinkSchema.index({ recipient_id: 1, created_at: -1 });

module.exports = mongoose.model('ShareLink', shareLinkSchema);
