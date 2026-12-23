/**
 * Server-side AES-256-GCM file encryption and decryption utilities.
 * Plaintext buffers exist only in RAM during upload/download and are never written to disk.
 */
const crypto = require('crypto');

const ALGORITHM = 'aes-256-gcm';
const IV_LENGTH_BYTES = 12; // 96-bit recommended nonce for GCM
const KEY_LENGTH_BYTES = 32; // 256-bit AES key

function getEncryptionKey() {
  const hex = (process.env.ENCRYPTION_KEY || '').trim();
  if (!hex) {
    throw new Error(
      'ENCRYPTION_KEY environment variable is required. Set a 64-hex-character key in server/.env.'
    );
  }
  if (!/^[0-9a-fA-F]{64}$/.test(hex)) {
    throw new Error(
      'ENCRYPTION_KEY must be exactly 64 hexadecimal characters (32 bytes for AES-256-GCM).'
    );
  }
  return Buffer.from(hex, 'hex');
}

function sha256Hex(buffer) {
  return crypto.createHash('sha256').update(buffer).digest('hex');
}

/**
 * Encrypt a plaintext Buffer using AES-256-GCM.
 * Returns { ciphertext, ivHex, authTagHex, checksumSha256 }.
 */
function encryptBuffer(plainBuffer) {
  const key = getEncryptionKey();
  const iv = crypto.randomBytes(IV_LENGTH_BYTES);
  const cipher = crypto.createCipheriv(ALGORITHM, key, iv);
  const ciphertext = Buffer.concat([cipher.update(plainBuffer), cipher.final()]);
  const authTag = cipher.getAuthTag();

  return {
    ciphertext,
    ivHex: iv.toString('hex'),
    authTagHex: authTag.toString('hex'),
    checksumSha256: sha256Hex(plainBuffer),
  };
}

/**
 * Decrypt an AES-256-GCM encrypted Buffer and verify its authentication tag.
 */
function decryptBuffer(ciphertext, ivHex, authTagHex) {
  const key = getEncryptionKey();
  const iv = Buffer.from(ivHex, 'hex');
  const authTag = Buffer.from(authTagHex, 'hex');
  const decipher = crypto.createDecipheriv(ALGORITHM, key, iv);
  decipher.setAuthTag(authTag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

module.exports = {
  ALGORITHM,
  getEncryptionKey,
  sha256Hex,
  encryptBuffer,
  decryptBuffer,
};
