/**
 * End-to-end API test suite for the SecureShare Node.js/Express/MongoDB backend.
 * Run against a running server (with MongoDB connected):
 *   cd server && API_URL=http://127.0.0.1:5000 npm test
 */
const assert = require('assert');
const crypto = require('crypto');

const API = (process.env.API_URL || 'http://127.0.0.1:5000').replace(/\/$/, '');
const runId = crypto.randomBytes(4).toString('hex');

async function req(method, path, { body, token, isJson = true } = {}) {
  const headers = {};
  if (token) headers.Authorization = `Bearer ${token}`;
  if (body && isJson) headers['Content-Type'] = 'application/json';
  const res = await fetch(`${API}${path}`, {
    method,
    headers,
    body: body ? (isJson ? JSON.stringify(body) : body) : undefined,
  });
  const text = await res.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    json = text;
  }
  return { status: res.status, data: json, headers: res.headers };
}

(async () => {
  console.log(`Testing SecureShare API at ${API} ...`);

  // 1. Health check
  const health = await req('GET', '/api/health');
  assert.strictEqual(health.status, 200);
  assert.strictEqual(health.data.encryption, 'AES-256-GCM');

  // 2. Auth: register Owner & Recipient
  const ownerEmail = `owner_${runId}@example.com`;
  const recEmail = `rec_${runId}@example.com`;
  const pw = 'Strong@Test123!';

  const regOwner = await req('POST', '/api/auth/register', {
    fullName: 'API Test Owner',
    username: `owner_${runId}`,
    email: ownerEmail,
    password: pw,
    confirmPassword: pw,
    role: 'owner',
  });
  assert.strictEqual(regOwner.status, 201);
  assert.ok(regOwner.data.token);

  const regRec = await req('POST', '/api/auth/register', {
    fullName: 'API Test Recipient',
    username: `rec_${runId}`,
    email: recEmail,
    password: pw,
    confirmPassword: pw,
    role: 'recipient',
  });
  assert.strictEqual(regRec.status, 201);

  // 3. Auth: login & GET /api/auth/profile
  const loginOwner = await req('POST', '/api/auth/login', { identifier: ownerEmail, password: pw });
  assert.strictEqual(loginOwner.status, 200);
  const ownerToken = loginOwner.data.token;

  const loginRec = await req('POST', '/api/auth/login', { identifier: recEmail, password: pw });
  assert.strictEqual(loginRec.status, 200);
  const recToken = loginRec.data.token;

  const prof = await req('GET', '/api/auth/profile', { token: ownerToken });
  assert.strictEqual(prof.status, 200);
  assert.strictEqual(prof.data.user.email, ownerEmail);

  // 4. Files: upload via Multer (multipart), list, get by ID
  const fd = new FormData();
  fd.append('files', new Blob(['SecureShare E2E test content'], { type: 'text/plain' }), 'e2e-test.txt');
  const uploadRes = await req('POST', '/api/files/upload', { body: fd, token: ownerToken, isJson: false });
  assert.strictEqual(uploadRes.status, 201);
  const fileId = uploadRes.data.file.id;

  const recUpload = await req('POST', '/api/files/upload', { body: fd, token: recToken, isJson: false });
  assert.strictEqual(recUpload.status, 403);

  const filesList = await req('GET', '/api/files', { token: ownerToken });
  assert.strictEqual(filesList.status, 200);
  assert.ok(filesList.data.files.some((f) => f.id === fileId));

  const fileDetail = await req('GET', `/api/files/${fileId}`, { token: ownerToken });
  assert.strictEqual(fileDetail.status, 200);
  assert.strictEqual(fileDetail.data.file.encryptionAlgo, 'AES-256-GCM');

  // 5. Shares: create, list sent/received
  const expiresAt = new Date(Date.now() + 3600 * 1000).toISOString();
  const shareRes = await req('POST', '/api/shares', {
    body: { fileId, recipientEmail: recEmail, expiresAt, maxDownloads: 1, message: 'Test share' },
    token: ownerToken,
  });
  assert.strictEqual(shareRes.status, 201);
  const { id: shareId, token: shareToken } = shareRes.data.share;

  const sent = await req('GET', '/api/shares/sent', { token: ownerToken });
  assert.strictEqual(sent.status, 200);
  assert.ok(sent.data.shares.some((s) => s.id === shareId));

  const received = await req('GET', '/api/shares/received', { token: recToken });
  assert.strictEqual(received.status, 200);
  assert.ok(received.data.shares.some((s) => s.id === shareId));

  // 6. Download: unauthenticated blocked (401), authorized succeeds (200), second hits limit (403)
  assert.strictEqual((await req('GET', `/api/download/${shareToken}`)).status, 401);
  const dl1 = await req('GET', `/api/download/${shareToken}`, { token: recToken });
  assert.strictEqual(dl1.status, 200);
  assert.strictEqual(dl1.data, 'SecureShare E2E test content');
  const dl2 = await req('GET', `/api/download/${shareToken}`, { token: recToken });
  assert.strictEqual(dl2.status, 403);

  // 7. Revoke
  const revokeRes = await req('POST', `/api/shares/${shareId}/revoke`, { token: ownerToken });
  assert.strictEqual(revokeRes.status, 200);
  assert.strictEqual(revokeRes.data.share.status, 'revoked');

  // 8. Activity (Owner-only) & Notifications
  assert.strictEqual((await req('GET', '/api/activity', { token: recToken })).status, 403);
  const act = await req('GET', '/api/activity', { token: ownerToken });
  assert.strictEqual(act.status, 200);
  assert.ok(act.data.logs.length > 0);

  const notifs = await req('GET', '/api/notifications', { token: recToken });
  assert.strictEqual(notifs.status, 200);
  assert.ok(notifs.data.notifications.length > 0);

  // 9. Delete file
  const delRes = await req('DELETE', `/api/files/${fileId}`, { token: ownerToken });
  assert.strictEqual(delRes.status, 200);

  console.log('ALL NODE.JS BACKEND E2E CHECKS PASSED!');
})().catch((err) => {
  console.error('TEST FAILED:', err);
  process.exit(1);
});
