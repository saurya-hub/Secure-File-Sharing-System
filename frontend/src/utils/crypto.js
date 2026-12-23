/**
 * Client-side Zero-Knowledge AES-256-GCM encryption utilities using Web Crypto API.
 * Files are encrypted inside the user's browser before upload; the decryption key
 * can be stored locally in the owner's browser vault or placed in the URL #fragment
 * so the server never receives the plaintext or encryption key.
 */

const VAULT_KEYS_STORAGE = 'secureshare_vault_keys_v1';

export function bytesToBase64(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < arr.length; i += chunkSize) {
    binary += String.fromCharCode.apply(null, arr.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

export function base64ToBytes(b64) {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function bytesToBase64Url(bytes) {
  return bytesToBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function base64UrlToBytes(b64url) {
  const padded = b64url.replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (padded.length % 4)) % 4;
  return base64ToBytes(padded + '='.repeat(padLen));
}

export async function sha256Hex(arrayBuffer) {
  const digest = await window.crypto.subtle.digest('SHA-256', arrayBuffer);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export async function encryptFileAes256(file) {
  if (!window.crypto?.subtle) {
    throw new Error('Web Crypto API is unavailable in this browser context.');
  }

  const key = await window.crypto.subtle.generateKey(
    { name: 'AES-GCM', length: 256 },
    true,
    ['encrypt', 'decrypt']
  );
  const iv = window.crypto.getRandomValues(new Uint8Array(12));
  const plainBuffer = await file.arrayBuffer();
  const checksum = await sha256Hex(plainBuffer);

  const cipherBuffer = await window.crypto.subtle.encrypt(
    { name: 'AES-GCM', iv },
    key,
    plainBuffer
  );
  const rawKey = new Uint8Array(await window.crypto.subtle.exportKey('raw', key));

  return {
    encryptedDataBase64: bytesToBase64(cipherBuffer),
    iv: bytesToBase64(iv),
    keyBase64Url: bytesToBase64Url(rawKey),
    checksum,
    sizeBytes: file.size,
  };
}

export async function decryptFileAes256(encryptedDataBase64, ivBase64, keyBase64Url) {
  const rawKey = base64UrlToBytes(keyBase64Url);
  const iv = base64ToBytes(ivBase64);
  const cipherBytes = base64ToBytes(encryptedDataBase64);

  const key = await window.crypto.subtle.importKey(
    'raw',
    rawKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt']
  );
  return window.crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, cipherBytes);
}

export function triggerBrowserDownload(arrayBuffer, fileName, mimeType) {
  const blob = new Blob([arrayBuffer], { type: mimeType || 'application/octet-stream' });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = fileName || 'download';
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function readVaultKeyMap() {
  try {
    return JSON.parse(localStorage.getItem(VAULT_KEYS_STORAGE) || '{}');
  } catch {
    return {};
  }
}

export function saveVaultKey(fileId, keyBase64Url) {
  const map = readVaultKeyMap();
  map[fileId] = keyBase64Url;
  localStorage.setItem(VAULT_KEYS_STORAGE, JSON.stringify(map));
}

export function getVaultKey(fileId) {
  const map = readVaultKeyMap();
  return map[fileId] || null;
}

export function deleteVaultKey(fileId) {
  const map = readVaultKeyMap();
  delete map[fileId];
  localStorage.setItem(VAULT_KEYS_STORAGE, JSON.stringify(map));
}
