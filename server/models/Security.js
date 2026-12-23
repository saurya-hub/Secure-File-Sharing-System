const mongoose = require('mongoose');
const ActivityLog = require('./ActivityLog');

const revokedTokenSchema = new mongoose.Schema(
  {
    jti: { type: String, required: true, unique: true },
    user_id: { type: String, required: true },
    expires_at: { type: Date, required: true, expires: 0 },
  },
  { collection: 'revoked_tokens', versionKey: false }
);

module.exports = {
  RevokedToken: mongoose.model('RevokedToken', revokedTokenSchema),
  AccessLog: ActivityLog,
};
