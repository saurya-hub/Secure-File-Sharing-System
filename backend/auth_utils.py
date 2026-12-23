"""Security helpers: bcrypt password hashing and HS256 JWT authentication."""

from __future__ import annotations

import hashlib
import os
import secrets
from datetime import datetime, timedelta, timezone

import bcrypt
import jwt

JWT_ALGORITHM = "HS256"
BCRYPT_ROUNDS = 12


def _get_jwt_secret() -> str:
    secret = os.environ.get("JWT_SECRET", "").strip()
    if secret:
        return secret
    # Ephemeral development fallback so startup succeeds in local dev if .env is omitted.
    # Always configure JWT_SECRET in production so tokens survive restarts.
    global _DEV_SECRET
    if _DEV_SECRET is None:
        _DEV_SECRET = secrets.token_hex(32)
    return _DEV_SECRET


_DEV_SECRET: str | None = None


def get_jwt_ttl_hours() -> int:
    try:
        hours = int(os.environ.get("JWT_EXPIRES_HOURS", "24"))
        return max(1, min(hours, 24 * 30))
    except ValueError:
        return 24


def hash_password(plain: str) -> str:
    """Hash a password or passcode using bcrypt with a unique per-value salt."""
    hashed = bcrypt.hashpw(plain.encode("utf-8"), bcrypt.gensalt(rounds=BCRYPT_ROUNDS))
    return hashed.decode("utf-8")


def verify_password(plain: str, stored_hash: str) -> bool:
    """Verify a plaintext password against a stored bcrypt hash in constant time."""
    if not plain or not stored_hash:
        return False
    try:
        return bcrypt.checkpw(plain.encode("utf-8"), stored_hash.encode("utf-8"))
    except ValueError:
        return False


def create_access_token(user: dict) -> tuple[str, str, str]:
    """Create a signed HS256 JWT containing user identity and role.

    Returns (token, jti, expires_at_iso).
    """
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(hours=get_jwt_ttl_hours())
    jti = secrets.token_hex(16)
    payload = {
        "sub": user["id"],
        "jti": jti,
        "username": user["username"],
        "email": user["email"],
        "fullName": user["fullName"],
        "role": user["role"],
        "iat": int(now.timestamp()),
        "exp": int(expires_at.timestamp()),
    }
    token = jwt.encode(payload, _get_jwt_secret(), algorithm=JWT_ALGORITHM)
    return token, jti, expires_at.replace(microsecond=0).isoformat().replace("+00:00", "Z")


def decode_access_token(token: str) -> dict:
    """Decode and validate an HS256 JWT. Raises jwt.PyJWTError on invalid/expired tokens."""
    return jwt.decode(
        token,
        _get_jwt_secret(),
        algorithms=[JWT_ALGORITHM],
        options={"require": ["sub", "jti", "role", "exp", "iat"]},
    )


def hash_reset_token(raw_token: str) -> str:
    """Store only the SHA-256 hash of single-use password reset tokens in MongoDB."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def validate_password_strength(password: str) -> list[str]:
    """Return a list of unmet strong-password requirements (empty list = valid)."""
    errors: list[str] = []
    if len(password) < 8:
        errors.append("at least 8 characters")
    if not any(ch.isupper() for ch in password):
        errors.append("an uppercase letter")
    if not any(ch.islower() for ch in password):
        errors.append("a lowercase letter")
    if not any(ch.isdigit() for ch in password):
        errors.append("a number")
    if not any(not ch.isalnum() for ch in password):
        errors.append("a special character")
    return errors
