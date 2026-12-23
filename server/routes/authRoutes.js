const crypto = require('crypto');
const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const User = require('../models/User');
const { RevokedToken } = require('../models/Security');
const { PasswordReset } = require('../models/ExtraModels');
const { authenticate } = require('../middleware/auth');
const { nowIso, recordActivity } = require('../utils/logger');

const router = express.Router();

const EMAIL_RE = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;
const USERNAME_RE = /^[a-zA-Z0-9_.-]{3,32}$/;
const VALID_ROLES = new Set(['owner', 'recipient']);
const BCRYPT_ROUNDS = 12;

function getJwtSecret() {
  const secret = (process.env.JWT_SECRET || '').trim();
  if (!secret) {
    throw new Error('JWT_SECRET environment variable is not configured.');
  }
  return secret;
}

function getJwtExpiresIn() {
  return (process.env.JWT_EXPIRES_IN || '24h').trim();
}

function passwordStrengthErrors(password = '') {
  const missing = [];
  if (password.length < 8) missing.push('at least 8 characters');
  if (!/[A-Z]/.test(password)) missing.push('an uppercase letter');
  if (!/[a-z]/.test(password)) missing.push('a lowercase letter');
  if (!/\d/.test(password)) missing.push('a number');
  if (!/[^a-zA-Z0-9]/.test(password)) missing.push('a special character');
  return missing;
}

function serializeUser(doc) {
  return {
    id: doc.id,
    fullName: doc.full_name,
    username: doc.username,
    email: doc.email,
    role: doc.role,
    createdAt: doc.created_at,
  };
}

function signToken(userDoc) {
  const jti = crypto.randomBytes(16).toString('hex');
  const token = jwt.sign(
    {
      sub: userDoc.id,
      jti,
      username: userDoc.username,
      email: userDoc.email,
      fullName: userDoc.full_name,
      role: userDoc.role,
    },
    getJwtSecret(),
    { algorithm: 'HS256', expiresIn: getJwtExpiresIn() }
  );
  const decoded = jwt.decode(token);
  const expiresAt = decoded?.exp ? new Date(decoded.exp * 1000).toISOString() : null;
  return { token, expiresAt };
}

function hashResetToken(raw) {
  return crypto.createHash('sha256').update(raw).digest('hex');
}

// POST /api/auth/register
router.post('/register', async (req, res, next) => {
  try {
    const fullName = String(req.body.fullName || '').trim();
    const username = String(req.body.username || '').trim().toLowerCase();
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');
    const confirmPassword = req.body.confirmPassword;
    const role = String(req.body.role || '').trim().toLowerCase();

    if (fullName.length < 2) {
      return res.status(400).json({ error: 'Full name must be at least 2 characters.' });
    }
    if (!USERNAME_RE.test(username)) {
      return res.status(400).json({
        error: 'Username must be 3–32 characters (letters, numbers, dots, underscores, or hyphens).',
      });
    }
    if (!EMAIL_RE.test(email)) {
      return res.status(400).json({ error: 'Please enter a valid email address.' });
    }
    const pwMissing = passwordStrengthErrors(password);
    if (pwMissing.length > 0) {
      return res.status(400).json({
        error: `Password must include ${pwMissing.join(', ')}.`,
        code: 'weak_password',
      });
    }
    if (confirmPassword !== undefined && String(confirmPassword) !== password) {
      return res.status(400).json({
        error: 'Password and Confirm Password do not match.',
        code: 'password_mismatch',
      });
    }
    if (!VALID_ROLES.has(role)) {
      return res.status(400).json({
        error: 'Please select a valid role: owner or recipient.',
        code: 'invalid_role',
      });
    }

    if (await User.findOne({ email }).lean()) {
      return res.status(409).json({ error: 'Email address is already registered.', code: 'email_exists' });
    }
    if (await User.findOne({ username }).lean()) {
      return res.status(409).json({ error: 'Username is already taken.', code: 'username_exists' });
    }

    const userId = `usr-${crypto.randomBytes(6).toString('hex')}`;
    const passwordHash = await bcrypt.hash(password, BCRYPT_ROUNDS);
    const now = nowIso();

    const userDoc = await User.create({
      id: userId,
      full_name: fullName.slice(0, 100),
      username,
      email,
      password_hash: passwordHash,
      role,
      created_at: now,
      updated_at: now,
    });

    const { token, expiresAt } = signToken(userDoc);
    await recordActivity({
      userId,
      action: 'auth.register',
      status: 'success',
      actorLabel: username,
      ipAddress: req.ip,
      detail: `Registered new ${role} account with bcrypt + JWT.`,
    });

    return res.status(201).json({ token, expiresAt, user: serializeUser(userDoc) });
  } catch (err) {
    if (err.code === 11000) {
      return res.status(409).json({ error: 'Email or username is already registered.' });
    }
    return next(err);
  }
});

// POST /api/auth/login
router.post('/login', async (req, res, next) => {
  try {
    const identifier = String(req.body.identifier || req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');

    if (!identifier || !password) {
      return res.status(400).json({ error: 'Email/Username and password are required.' });
    }

    const user = await User.findOne({
      $or: [{ email: identifier }, { username: identifier }],
    }).lean();

    const valid = user ? await bcrypt.compare(password, user.password_hash) : false;
    if (!user || !valid) {
      if (user) {
        await recordActivity({
          userId: user.id,
          action: 'auth.login_failed',
          status: 'blocked',
          actorLabel: identifier,
          ipAddress: req.ip,
          detail: 'Invalid password login attempt blocked.',
        });
      }
      return res.status(401).json({
        error: 'Invalid email/username or password.',
        code: 'invalid_credentials',
      });
    }

    const { token, expiresAt } = signToken(user);
    await recordActivity({
      userId: user.id,
      action: 'auth.login',
      status: 'success',
      actorLabel: user.username,
      ipAddress: req.ip,
      detail: `Authenticated ${user.role} session issued via JWT.`,
    });

    return res.json({ token, expiresAt, user: serializeUser(user) });
  } catch (err) {
    return next(err);
  }
});

// GET /api/auth/profile (and /api/auth/me alias)
router.get('/profile', authenticate, (req, res) => {
  return res.json({ user: serializeUser(req.user) });
});
router.get('/me', authenticate, (req, res) => {
  return res.json({ user: serializeUser(req.user) });
});

// PUT /api/auth/profile
router.put('/profile', authenticate, async (req, res, next) => {
  try {
    const fullName = String(req.body.fullName ?? req.user.full_name).trim();
    const username = String(req.body.username ?? req.user.username).trim().toLowerCase();

    if (fullName.length < 2) {
      return res.status(400).json({ error: 'Full name must be at least 2 characters.' });
    }
    if (!USERNAME_RE.test(username)) {
      return res.status(400).json({ error: 'Invalid username format.' });
    }
    if (username !== req.user.username && (await User.findOne({ username }).lean())) {
      return res.status(409).json({ error: 'That username is already taken.' });
    }

    const updated = await User.findOneAndUpdate(
      { id: req.user.id },
      { $set: { full_name: fullName.slice(0, 100), username, updated_at: nowIso() } },
      { new: true }
    ).lean();

    const { token, expiresAt } = signToken(updated);
    await recordActivity({
      userId: req.user.id,
      action: 'account.profile_update',
      status: 'info',
      actorLabel: username,
      ipAddress: req.ip,
      detail: 'Updated profile information.',
    });

    return res.json({ user: serializeUser(updated), token, expiresAt });
  } catch (err) {
    return next(err);
  }
});

// PUT /api/auth/password
router.put('/password', authenticate, async (req, res, next) => {
  try {
    const currentPassword = String(req.body.currentPassword || '');
    const newPassword = String(req.body.newPassword || '');
    const confirmPassword = String(req.body.confirmPassword || '');

    const ok = await bcrypt.compare(currentPassword, req.user.password_hash);
    if (!ok) {
      await recordActivity({
        userId: req.user.id,
        action: 'auth.password_change_failed',
        status: 'blocked',
        actorLabel: req.user.username,
        ipAddress: req.ip,
        detail: 'Incorrect current password during password change.',
      });
      return res.status(403).json({ error: 'Current password is incorrect.' });
    }

    const missing = passwordStrengthErrors(newPassword);
    if (missing.length > 0) {
      return res.status(400).json({ error: `New password must include ${missing.join(', ')}.` });
    }
    if (newPassword !== confirmPassword) {
      return res.status(400).json({ error: 'New password and confirmation do not match.' });
    }

    await User.updateOne(
      { id: req.user.id },
      { $set: { password_hash: await bcrypt.hash(newPassword, BCRYPT_ROUNDS), updated_at: nowIso() } }
    );
    await recordActivity({
      userId: req.user.id,
      action: 'auth.password_change',
      status: 'success',
      actorLabel: req.user.username,
      ipAddress: req.ip,
      detail: 'Password updated with new bcrypt hash.',
    });

    return res.json({ ok: true, message: 'Password changed successfully.' });
  } catch (err) {
    return next(err);
  }
});

// POST /api/auth/logout
router.post('/logout', authenticate, async (req, res, next) => {
  try {
    if (req.tokenClaims?.jti && req.tokenClaims?.exp) {
      await RevokedToken.updateOne(
        { jti: req.tokenClaims.jti },
        {
          $setOnInsert: {
            jti: req.tokenClaims.jti,
            user_id: req.user.id,
            expires_at: new Date(req.tokenClaims.exp * 1000),
          },
        },
        { upsert: true }
      );
    }
    await recordActivity({
      userId: req.user.id,
      action: 'auth.logout',
      status: 'info',
      actorLabel: req.user.username,
      ipAddress: req.ip,
      detail: 'JWT token revoked and user logged out.',
    });
    return res.json({ ok: true });
  } catch (err) {
    return next(err);
  }
});

// POST /api/auth/forgot-password
router.post('/forgot-password', async (req, res, next) => {
  try {
    const email = String(req.body.email || '').trim().toLowerCase();
    if (!EMAIL_RE.test(email)) {
      return res.status(400).json({ error: 'Please enter a valid email address.' });
    }

    const user = await User.findOne({ email }).lean();
    const payload = {
      ok: true,
      message: 'If an account matches that email, a password reset token has been generated.',
    };

    if (user) {
      const rawToken = crypto.randomBytes(24).toString('base64url');
      const ttlMin = Number(process.env.RESET_TOKEN_TTL_MINUTES || 30);
      await PasswordReset.create({
        token_hash: hashResetToken(rawToken),
        user_id: user.id,
        used: false,
        expires_at: new Date(Date.now() + ttlMin * 60 * 1000),
        created_at: nowIso(),
      });
      await recordActivity({
        userId: user.id,
        action: 'auth.password_reset_requested',
        status: 'info',
        actorLabel: user.username,
        ipAddress: req.ip,
        detail: 'Single-use password reset token generated.',
      });
      if (!process.env.SMTP_HOST && process.env.NODE_ENV !== 'production') {
        payload.resetToken = rawToken;
        payload.expiresInMinutes = ttlMin;
      }
    }

    return res.json(payload);
  } catch (err) {
    return next(err);
  }
});

// POST /api/auth/reset-password
router.post('/reset-password', async (req, res, next) => {
  try {
    const rawToken = String(req.body.token || '').trim();
    const newPassword = String(req.body.newPassword || '');
    const confirmPassword = req.body.confirmPassword;

    if (!rawToken) return res.status(400).json({ error: 'Reset token is required.' });
    const missing = passwordStrengthErrors(newPassword);
    if (missing.length > 0) {
      return res.status(400).json({ error: `Password must include ${missing.join(', ')}.` });
    }
    if (confirmPassword !== undefined && String(confirmPassword) !== newPassword) {
      return res.status(400).json({ error: 'Passwords do not match.' });
    }

    const tokenHash = hashResetToken(rawToken);
    const rec = await PasswordReset.findOne({ token_hash: tokenHash, used: false });
    if (!rec || rec.expires_at.getTime() <= Date.now()) {
      return res.status(400).json({ error: 'Reset token is invalid or expired.' });
    }

    await User.updateOne(
      { id: rec.user_id },
      { $set: { password_hash: await bcrypt.hash(newPassword, BCRYPT_ROUNDS), updated_at: nowIso() } }
    );
    rec.used = true;
    await rec.save();

    await recordActivity({
      userId: rec.user_id,
      action: 'auth.password_reset_complete',
      status: 'success',
      actorLabel: 'User',
      ipAddress: req.ip,
      detail: 'Password reset and re-hashed with bcrypt.',
    });

    return res.json({ ok: true, message: 'Password reset successfully. You can now sign in.' });
  } catch (err) {
    return next(err);
  }
});

module.exports = router;
