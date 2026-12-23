const mongoose = require('mongoose');

const activityLogSchema = new mongoose.Schema(
  {
    id: { type: String, required: true, unique: true, index: true },
    user_id: { type: String, index: true, default: null },
    file_id: { type: String, default: null },
    file_name: { type: String, default: '' },
    share_id: { type: String, default: null },
    action: { type: String, required: true },
    activity_type: { type: String, required: true },
    status: { type: String, enum: ['success', 'blocked', 'info'], default: 'info' },
    actor_label: { type: String, default: '' },
    ip_address: { type: String, default: '' },
    detail: { type: String, default: '' },
    created_at: { type: String, required: true },
  },
  { collection: 'access_logs', versionKey: false }
);

activityLogSchema.index({ user_id: 1, created_at: -1 });

module.exports = mongoose.model('ActivityLog', activityLogSchema);
