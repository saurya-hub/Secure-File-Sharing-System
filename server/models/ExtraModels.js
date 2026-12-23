const mongoose = require('mongoose');

const passwordResetSchema = new mongoose.Schema(
  {
    token_hash: { type: String, required: true, unique: true },
    user_id: { type: String, required: true },
    used: { type: Boolean, default: false },
    expires_at: { type: Date, required: true, expires: 0 },
    created_at: { type: String, required: true },
  },
  { collection: 'password_resets', versionKey: false }
);

const shareRequestSchema = new mongoose.Schema(
  {
    id: { type: String, required: true, unique: true, index: true },
    file_id: { type: String, required: true },
    file_name: { type: String, default: '' },
    owner_id: { type: String, required: true, index: true },
    requester_id: { type: String, required: true, index: true },
    requester_name: { type: String, default: '' },
    requester_email: { type: String, required: true, lowercase: true },
    message: { type: String, default: '', maxlength: 400 },
    status: { type: String, enum: ['pending', 'approved', 'denied'], default: 'pending' },
    response_note: { type: String, default: '' },
    created_share_id: { type: String, default: null },
    created_share_token: { type: String, default: null },
    created_at: { type: String, required: true },
    updated_at: { type: String, required: true },
  },
  { collection: 'share_requests', versionKey: false }
);

const contactMessageSchema = new mongoose.Schema(
  {
    id: { type: String, required: true, unique: true },
    name: { type: String, required: true, maxlength: 100 },
    email: { type: String, required: true, lowercase: true, maxlength: 160 },
    subject: { type: String, default: 'General Inquiry', maxlength: 140 },
    message: { type: String, required: true, maxlength: 2000 },
    created_at: { type: String, required: true },
  },
  { collection: 'contact_messages', versionKey: false }
);

module.exports = {
  PasswordReset: mongoose.model('PasswordReset', passwordResetSchema),
  ShareRequest: mongoose.model('ShareRequest', shareRequestSchema),
  ContactMessage: mongoose.model('ContactMessage', contactMessageSchema),
};
