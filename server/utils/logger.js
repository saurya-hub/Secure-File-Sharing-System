const crypto = require('crypto');
const ActivityLog = require('../models/ActivityLog');
const Notification = require('../models/Notification');
const FileModel = require('../models/File');

const ACTIVITY_TYPE_MAP = {
  'auth.login': 'User Login',
  'auth.register': 'User Registration',
  'auth.logout': 'User Logout',
  'auth.login_failed': 'Failed Access Attempt',
  'auth.password_change': 'Password Changed',
  'auth.password_change_failed': 'Failed Access Attempt',
  'auth.password_reset_requested': 'Password Reset Requested',
  'auth.password_reset_complete': 'Password Reset Completed',
  'account.profile_update': 'Profile Updated',
  'file.upload': 'File Upload',
  'file.download': 'File Download',
  'file.delete': 'File Deleted',
  'file.revoke_all': 'Access Revoked',
  'share.create': 'File Share',
  'share.download': 'File Download',
  'share.revoke': 'Access Revoked',
  'share.blocked': 'Failed Access Attempt',
  'share.unauthorized': 'Failed Access Attempt',
  'recipient.download': 'File Download',
  'request.received': 'Share Request',
  'request.approve': 'File Share',
  'request.deny': 'Access Revoked',
};

function nowIso() {
  return new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
}

async function recordActivity({
  userId,
  action,
  status = 'info',
  actorLabel = '',
  ipAddress = '',
  detail = '',
  fileId = null,
  fileName = '',
  shareId = null,
}) {
  let resolvedName = fileName;
  if (!resolvedName && fileId) {
    const f = await FileModel.findOne({ id: fileId }).select('original_name').lean();
    if (f) resolvedName = f.original_name;
  }
  return ActivityLog.create({
    id: `log-${crypto.randomBytes(6).toString('hex')}`,
    user_id: userId || null,
    file_id: fileId,
    file_name: String(resolvedName || '').slice(0, 200),
    share_id: shareId,
    action,
    activity_type: ACTIVITY_TYPE_MAP[action] || action,
    status,
    actor_label: String(actorLabel || '').slice(0, 120),
    ip_address: String(ipAddress || '').slice(0, 64),
    detail: String(detail || '').slice(0, 400),
    created_at: nowIso(),
  });
}

async function createNotification({
  userId,
  type = 'info',
  title,
  message,
  relatedFileId = null,
  relatedShareId = null,
}) {
  return Notification.create({
    id: `ntf-${crypto.randomBytes(6).toString('hex')}`,
    user_id: userId,
    type,
    title: String(title || '').slice(0, 140),
    message: String(message || '').slice(0, 500),
    read: false,
    related_file_id: relatedFileId,
    related_share_id: relatedShareId,
    created_at: nowIso(),
  });
}

function serializeLog(doc) {
  return {
    id: doc.id,
    fileId: doc.file_id || null,
    fileName: doc.file_name || '',
    shareId: doc.share_id || null,
    action: doc.action,
    activityType: doc.activity_type || ACTIVITY_TYPE_MAP[doc.action] || doc.action,
    status: doc.status,
    actorLabel: doc.actor_label || '',
    ipAddress: doc.ip_address || '',
    detail: doc.detail || '',
    createdAt: doc.created_at,
  };
}

function serializeNotification(doc) {
  return {
    id: doc.id,
    type: doc.type,
    title: doc.title,
    message: doc.message,
    read: Boolean(doc.read),
    relatedFileId: doc.related_file_id || null,
    relatedShareId: doc.related_share_id || null,
    createdAt: doc.created_at,
  };
}

module.exports = {
  ACTIVITY_TYPE_MAP,
  nowIso,
  recordActivity,
  createNotification,
  serializeLog,
  serializeNotification,
};
