"""MongoDB database layer for SecureShare (using pymongo)."""

from __future__ import annotations

import os
import secrets
from datetime import datetime, timezone

from dotenv import load_dotenv
from pymongo import ASCENDING, DESCENDING, MongoClient

from auth_utils import hash_password

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
load_dotenv(os.path.join(BASE_DIR, ".env"))

MONGO_URI = os.environ.get("MONGO_URI", "mongodb://127.0.0.1:27017")
MONGO_DB_NAME = os.environ.get("MONGO_DB_NAME", "secureshare")
STORAGE_DIR = os.environ.get("SECURESHARE_STORAGE", os.path.join(BASE_DIR, "storage"))

_client: MongoClient | None = None
_db = None


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def utc_now_iso() -> str:
    return utc_now().replace(microsecond=0).isoformat().replace("+00:00", "Z")


def parse_iso(value: str | datetime | None) -> datetime | None:
    if not value:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    normalized = str(value).replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def set_database_override(db) -> None:
    """Allow isolated tests to inject a mock/temporary Mongo-compatible database."""
    global _db
    _db = db


def get_db():
    """Return the active MongoDB database instance."""
    global _client, _db
    if _db is not None:
        return _db
    os.makedirs(STORAGE_DIR, exist_ok=True)
    uri = os.environ.get("MONGO_URI", MONGO_URI)
    db_name = os.environ.get("MONGO_DB_NAME", MONGO_DB_NAME)
    _client = MongoClient(uri, serverSelectionTimeoutMS=5000, tz_aware=True)
    # Fail fast with a clear message if MongoDB is not reachable.
    _client.admin.command("ping")
    _db = _client[db_name]
    return _db


def ensure_indexes(db) -> None:
    db.users.create_index([("email", ASCENDING)], unique=True)
    db.users.create_index([("username", ASCENDING)], unique=True)
    db.users.create_index([("id", ASCENDING)], unique=True)

    db.revoked_tokens.create_index([("jti", ASCENDING)], unique=True)
    db.revoked_tokens.create_index([("expires_at", ASCENDING)], expireAfterSeconds=0)

    db.password_resets.create_index([("token_hash", ASCENDING)], unique=True)
    db.password_resets.create_index([("expires_at", ASCENDING)], expireAfterSeconds=0)

    db.files.create_index([("id", ASCENDING)], unique=True)
    db.files.create_index([("owner_id", ASCENDING), ("created_at", DESCENDING)])
    db.files.create_index([("storage_name", ASCENDING)], unique=True)

    db.share_links.create_index([("id", ASCENDING)], unique=True)
    db.share_links.create_index([("token", ASCENDING)], unique=True)
    db.share_links.create_index([("owner_id", ASCENDING), ("created_at", DESCENDING)])
    db.share_links.create_index([("recipient_id", ASCENDING), ("created_at", DESCENDING)])
    db.share_links.create_index([("recipient_email", ASCENDING), ("created_at", DESCENDING)])

    db.access_logs.create_index([("user_id", ASCENDING), ("created_at", DESCENDING)])
    db.share_requests.create_index([("id", ASCENDING)], unique=True)
    db.share_requests.create_index([("owner_id", ASCENDING), ("created_at", DESCENDING)])
    db.share_requests.create_index([("requester_id", ASCENDING), ("created_at", DESCENDING)])
    db.contact_messages.create_index([("created_at", DESCENDING)])


def seed_demo_users(db) -> None:
    """Seed one Owner demo account and one Recipient demo account (bcrypt hashed)."""
    now = utc_now_iso()
    demo_accounts = [
        {
            "id": "usr-demo-owner",
            "full_name": "Alex Morgan",
            "username": "owner_demo",
            "email": "owner@secureshare.io",
            "password": "Owner@2026!",
            "role": "owner",
            "welcome_detail": "Demo Owner workspace initialized with AES-256-GCM vault.",
        },
        {
            "id": "usr-demo-recipient",
            "full_name": "Jordan Blake",
            "username": "recipient_demo",
            "email": "recipient@secureshare.io",
            "password": "Recipient@2026!",
            "role": "recipient",
            "welcome_detail": "Demo Recipient inbox initialized for secure file access.",
        },
    ]

    for acct in demo_accounts:
        if db.users.find_one({"email": acct["email"]}):
            continue
        db.users.insert_one(
            {
                "id": acct["id"],
                "full_name": acct["full_name"],
                "username": acct["username"],
                "email": acct["email"],
                "password_hash": hash_password(acct["password"]),
                "role": acct["role"],
                "created_at": now,
                "updated_at": now,
            }
        )
        db.access_logs.insert_one(
            {
                "id": f"log-{secrets.token_hex(6)}",
                "user_id": acct["id"],
                "file_id": None,
                "share_id": None,
                "action": "account.ready",
                "status": "info",
                "actor_label": "System",
                "ip_address": "127.0.0.1",
                "detail": acct["welcome_detail"],
                "created_at": now,
            }
        )


def init_db() -> None:
    os.makedirs(STORAGE_DIR, exist_ok=True)
    db = get_db()
    ensure_indexes(db)
    seed_demo_users(db)
