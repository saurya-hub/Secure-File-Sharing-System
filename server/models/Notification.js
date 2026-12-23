const mongoose = require('mongoose');

const notificationSchema = new mongoose.Schema(
  {
    id: { type: String, required: true, unique: true, index: true },
    user_id: { type: String, required: true, index: true },
    type: { type: String, enum: ['info', 'success', 'warning', 'danger'], default: 'info' },
    title: { type: String, required: true, maxlength: 140 },
    message: { type: String, required: true, maxlength: 500 },
    read: { type: Boolean, default: false },
    related_file_id: { type: String, default: null },
    related_share_id: { type: String, default: null },
    created_at: { type: String, required: true },
  },
  { collection: 'notifications', versionKey: false }
);

notificationSchema.index({ user_id: 1, created_at: -1 });

module.exports = mongoose.model('Notification', notificationSchema);
