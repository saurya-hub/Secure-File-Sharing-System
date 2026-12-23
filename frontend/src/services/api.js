/**
 * SecureShare REST API client (MongoDB + bcrypt + JWT).
 */

const TOKEN_STORAGE_KEY = 'secureshare_jwt_token';
const API_BASE = (import.meta.env.VITE_API_BASE_URL || '').replace(/\/$/, '');

export function getStoredToken() {
  return localStorage.getItem(TOKEN_STORAGE_KEY);
}

export function setStoredToken(token) {
  if (token) {
    localStorage.setItem(TOKEN_STORAGE_KEY, token);
  } else {
    localStorage.removeItem(TOKEN_STORAGE_KEY);
  }
}

async function request(path, { method = 'GET', body, auth = true } = {}) {
  const headers = { 'Content-Type': 'application/json' };
  const token = getStoredToken();
  if (auth && token) {
    headers.Authorization = `Bearer ${token}`;
  }

  let res;
  try {
    res = await fetch(`${API_BASE}${path}`, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
  } catch {
    throw new Error(
      'Cannot reach the SecureShare API server. Start it with: python backend/app.py'
    );
  }

  let data = {};
  try {
    data = await res.json();
  } catch {
    data = {};
  }

  if (!res.ok) {
    const err = new Error(data.error || `Request failed (${res.status})`);
    err.status = res.status;
    err.code = data.code || 'error';
    throw err;
  }

  return data;
}

export const api = {
  health: () => request('/api/health', { auth: false }),

  // Auth (JWT + bcrypt)
  register: (payload) =>
    request('/api/auth/register', { method: 'POST', body: payload, auth: false }),
  login: (payload) =>
    request('/api/auth/login', { method: 'POST', body: payload, auth: false }),
  logout: () => request('/api/auth/logout', { method: 'POST' }),
  me: () => request('/api/auth/profile'),
  profile: () => request('/api/auth/profile'),
  forgotPassword: (email) =>
    request('/api/auth/forgot-password', { method: 'POST', body: { email }, auth: false }),
  resetPassword: (payload) =>
    request('/api/auth/reset-password', { method: 'POST', body: payload, auth: false }),

  // Role Dashboards
  dashboardStats: () => request('/api/dashboard/stats'),
  recipientDashboard: () => request('/api/recipient/dashboard'),

  // Owner Files
  listFiles: () => request('/api/files'),
  getFile: (fileId) => request(`/api/files/${encodeURIComponent(fileId)}`),
  getUploadPolicy: () => request('/api/files/upload-policy'),
  uploadFile: (payload) => request('/api/files/upload', { method: 'POST', body: payload }),
  /**
   * Real multipart/form-data upload using XMLHttpRequest for byte-accurate progress
   * and true cancellation via xhr.abort(). Targets the Multer backend endpoint.
   */
  uploadFileWithProgress: (file, { onProgress, onRegisterAbort } = {}) =>
    new Promise((resolve, reject) => {
      const xhr = new XMLHttpRequest();
      const token = getStoredToken();
      const formData = new FormData();
      formData.append('files', file);

      xhr.open('POST', `${API_BASE}/api/files/upload`, true);
      if (token) {
        xhr.setRequestHeader('Authorization', `Bearer ${token}`);
      }

      if (onRegisterAbort) {
        onRegisterAbort(() => xhr.abort());
      }

      xhr.upload.onprogress = (event) => {
        if (event.lengthComputable && onProgress) {
          const percent = Math.round((event.loaded / event.total) * 100);
          onProgress({ loaded: event.loaded, total: event.total, percent });
        }
      };

      xhr.onload = () => {
        let data = {};
        try {
          data = JSON.parse(xhr.responseText || '{}');
        } catch {
          data = {};
        }
        if (xhr.status >= 200 && xhr.status < 300) {
          resolve(data);
        } else {
          const err = new Error(data.error || `Upload failed (${xhr.status}).`);
          err.status = xhr.status;
          err.code = data.code || 'upload_error';
          reject(err);
        }
      };

      xhr.onerror = () => {
        const err = new Error(
          'Network error during upload. Ensure the Multer upload server is running.'
        );
        err.code = 'network_error';
        reject(err);
      };

      xhr.onabort = () => {
        const err = new Error('Upload cancelled by user.');
        err.code = 'aborted';
        reject(err);
      };

      xhr.send(formData);
    }),
  downloadFile: (fileId) => request(`/api/files/${encodeURIComponent(fileId)}/download`),
  deleteFile: (fileId) => request(`/api/files/${encodeURIComponent(fileId)}`, { method: 'DELETE' }),

  // Share Links
  listRecipients: () => request('/api/users/recipients'),
  createShare: (fileId, payload) =>
    request('/api/shares', { method: 'POST', body: { ...payload, fileId } }),
  revokeAllFileShares: (fileId) =>
    request(`/api/files/${encodeURIComponent(fileId)}/revoke-all`, { method: 'POST' }),
  listShares: () => request('/api/shares/sent'),
  listSentShares: () => request('/api/shares/sent'),
  listReceivedShares: () => request('/api/shares/received'),
  revokeShare: (shareId) =>
    request(`/api/shares/${encodeURIComponent(shareId)}/revoke`, { method: 'POST' }),

  // Share Requests
  listShareRequests: (params = {}) => {
    const qs = new URLSearchParams(params).toString();
    return request(`/api/share-requests${qs ? `?${qs}` : ''}`);
  },
  createShareRequest: (payload) =>
    request('/api/share-requests', { method: 'POST', body: payload }),
  approveShareRequest: (reqId, payload = {}) =>
    request(`/api/share-requests/${encodeURIComponent(reqId)}/approve`, { method: 'POST', body: payload }),
  denyShareRequest: (reqId, payload = {}) =>
    request(`/api/share-requests/${encodeURIComponent(reqId)}/deny`, { method: 'POST', body: payload }),

  // Settings
  updateProfile: (payload) =>
    request('/api/auth/profile', { method: 'PUT', body: payload }),
  changePassword: (payload) =>
    request('/api/auth/password', { method: 'PUT', body: payload }),

  // Protected Recipient Share Endpoints (backend enforces JWT + exact recipient_id)
  getPublicShare: (token) => request(`/api/s/${encodeURIComponent(token)}`, { auth: true }),
  downloadPublicShare: (token, passcode = '') =>
    request(`/api/s/${encodeURIComponent(token)}/download`, {
      method: 'POST',
      body: { passcode },
      auth: true,
    }),

  // Activity, Notifications & Contact
  listLogs: (params = {}) => {
    const qs = new URLSearchParams(params).toString();
    return request(`/api/activity${qs ? `?${qs}` : ''}`);
  },
  listNotifications: () => request('/api/notifications'),
  markNotificationRead: (id) =>
    request(`/api/notifications/${encodeURIComponent(id)}/read`, { method: 'POST' }),
  markAllNotificationsRead: () =>
    request('/api/notifications/read-all', { method: 'POST' }),
  submitContact: (payload) => request('/api/contact', { method: 'POST', body: payload, auth: false }),
};
