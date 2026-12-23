const jwt = require('jsonwebtoken');
const User = require('../models/User');
const { RevokedToken } = require('../models/Security');

function getJwtSecret() {
  return process.env.JWT_SECRET || '';
}

/**
 * Verify HS256 JWT token, check revocation list, and load the MongoDB user record.
 */
async function authenticate(req, res, next) {
  const header = req.headers.authorization || '';
  if (!header.startsWith('Bearer ')) {
    return res.status(401).json({
      error: 'Authentication required. Please log in as an Owner.',
      code: 'unauthorized',
    });
  }

  const token = header.slice(7).trim();
  if (!token) {
    return res.status(401).json({ error: 'Bearer token is missing.', code: 'unauthorized' });
  }

  const secret = getJwtSecret();
  if (!secret) {
    return res.status(500).json({ error: 'Server JWT_SECRET is not configured.', code: 'config_error' });
  }

  let claims;
  try {
    claims = jwt.verify(token, secret, { algorithms: ['HS256'] });
  } catch (err) {
    const expired = err.name === 'TokenExpiredError';
    return res.status(401).json({
      error: expired
        ? 'Your session has expired. Please sign in again.'
        : 'Invalid authentication token.',
      code: expired ? 'token_expired' : 'invalid_token',
    });
  }

  if (claims.jti) {
    const revoked = await RevokedToken.findOne({ jti: claims.jti }).lean();
    if (revoked) {
      return res.status(401).json({
        error: 'This session has been revoked. Please sign in again.',
        code: 'token_revoked',
      });
    }
  }

  const user = await User.findOne({ id: claims.sub }).lean();
  if (!user) {
    return res.status(401).json({ error: 'Account no longer exists.', code: 'unauthorized' });
  }

  req.user = user;
  req.tokenClaims = claims;
  return next();
}

/**
 * Enforce role-based authorization (e.g. requireRole('owner')).
 */
function requireRole(...allowedRoles) {
  return (req, res, next) => {
    if (!req.user) {
      return res.status(401).json({ error: 'Authentication required.', code: 'unauthorized' });
    }
    if (!allowedRoles.includes(req.user.role)) {
      return res.status(403).json({
        error: `Access denied. Only ${allowedRoles.join(' / ')} accounts can perform this action.`,
        code: 'forbidden',
      });
    }
    return next();
  };
}

module.exports = { authenticate, requireRole };
