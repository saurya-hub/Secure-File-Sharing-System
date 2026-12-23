"""SecureShare REST API server (MongoDB + bcrypt + JWT).

Run with:
    python backend/app.py
"""

from __future__ import annotations

import base64
import binascii
import json
import mimetypes
import os
import re
import secrets
import sys
import uuid
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

import jwt
from dotenv import load_dotenv
from pymongo import DESCENDING
from pymongo.errors import DuplicateKeyError, PyMongoError

BACKEND_DIR = os.path.dirname(os.path.abspath(__file__))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

load_dotenv(os.path.join(BACKEND_DIR, ".env"))

from auth_utils import (
    create_access_token,
    decode_access_token,
    hash_password,
    hash_reset_token,
    validate_password_strength,
    verify_password,
)
from database import (
    STORAGE_DIR,
    get_db,
    init_db,
    parse_iso,
    utc_now,
    utc_now_iso,
)

REPO_ROOT = os.path.dirname(BACKEND_DIR)
FRONTEND_DIST = os.path.join(REPO_ROOT, "frontend", "dist")
MAX_JSON_BODY_BYTES = 70 * 1024 * 1024
MAX_FILE_BYTES = 50 * 1024 * 1024
RESET_TOKEN_TTL_MINUTES = int(os.environ.get("RESET_TOKEN_TTL_MINUTES", "30"))

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{3,32}$")
SAFE_NAME_RE = re.compile(r"[\r\n\t\x00/\\]+")
VALID_ROLES = {"owner", "recipient"}

ALLOWED_ORIGINS = {
    "http://localhost",
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:4173",
    "http://127.0.0.1:4173",
    "http://localhost:5000",
    "http://127.0.0.1:5000",
}


def sanitize_filename(name: str) -> str:
    cleaned = SAFE_NAME_RE.sub("_", (name or "untitled").strip())
    return cleaned[:200] or "untitled"


def compute_share_status(doc: dict) -> str:
    if doc.get("revoked"):
        return "revoked"
    expires_at = doc.get("expires_at")
    if expires_at:
        exp = parse_iso(expires_at)
        if exp and utc_now() >= exp:
            return "expired"
    max_dl = doc.get("max_downloads")
    if max_dl is not None and doc.get("download_count", 0) >= max_dl:
        return "limit_reached"
    return "active"


def serialize_user(doc: dict) -> dict:
    """Never include password_hash in serialized responses."""
    return {
        "id": doc["id"],
        "fullName": doc["full_name"],
        "username": doc["username"],
        "email": doc["email"],
        "role": doc["role"],
        "createdAt": doc["created_at"],
    }


def serialize_file(doc: dict, active_shares: int = 0, total_downloads: int = 0, total_shares: int = 0) -> dict:
    if active_shares > 0:
        shared_status = "shared"
    elif total_shares > 0:
        shared_status = "revoked"
    else:
        shared_status = "private"
    return {
        "id": doc["id"],
        "name": doc["original_name"],
        "mimeType": doc["mime_type"],
        "sizeBytes": doc["size_bytes"],
        "encryptedSize": doc["encrypted_size"],
        "iv": doc.get("iv_b64", ""),
        "checksum": doc.get("checksum_sha256", ""),
        "encryptionAlgo": doc.get("encryption_algo", "AES-256-GCM"),
        "clientEncrypted": bool(doc.get("client_encrypted", True)),
        "createdAt": doc["created_at"],
        "activeShares": active_shares,
        "totalShares": total_shares,
        "totalDownloads": total_downloads,
        "sharedStatus": shared_status,
    }


def serialize_share_request(doc: dict, file_doc: dict | None = None) -> dict:
    return {
        "id": doc["id"],
        "fileId": doc["file_id"],
        "fileName": file_doc["original_name"] if file_doc else doc.get("file_name", ""),
        "ownerId": doc["owner_id"],
        "requesterId": doc.get("requester_id", ""),
        "requesterName": doc.get("requester_name", ""),
        "requesterEmail": doc.get("requester_email", ""),
        "message": doc.get("message", ""),
        "status": doc.get("status", "pending"),
        "responseNote": doc.get("response_note", ""),
        "createdShareId": doc.get("created_share_id"),
        "createdShareToken": doc.get("created_share_token"),
        "createdAt": doc["created_at"],
        "updatedAt": doc.get("updated_at", doc["created_at"]),
    }


def serialize_share(doc: dict, file_doc: dict | None = None, owner_doc: dict | None = None) -> dict:
    computed_status = compute_share_status(doc)
    return {
        "id": doc["id"],
        "token": doc["token"],
        "ownerId": doc["owner_id"],
        "recipientId": doc.get("recipient_id", ""),
        "fileId": doc["file_id"],
        "fileName": file_doc["original_name"] if file_doc else doc.get("file_name", ""),
        "fileSize": file_doc["size_bytes"] if file_doc else doc.get("file_size", 0),
        "ownerName": owner_doc["full_name"] if owner_doc else "",
        "recipientName": doc.get("recipient_name", ""),
        "recipientEmail": doc.get("recipient_email", ""),
        "label": doc.get("label", ""),
        "message": doc.get("message", ""),
        "hasPasscode": bool(doc.get("passcode_hash")),
        "maxDownloads": doc.get("max_downloads"),
        "downloadCount": doc.get("download_count", 0),
        "remainingDownloads": (
            max(0, doc["max_downloads"] - doc.get("download_count", 0))
            if doc.get("max_downloads") is not None
            else None
        ),
        "expiresAt": doc.get("expires_at"),
        "revoked": bool(doc.get("revoked", False)),
        "revokedAt": doc.get("revoked_at"),
        "accessStatus": computed_status,
        "status": computed_status,
        "createdAt": doc["created_at"],
    }


ACTIVITY_TYPE_MAP = {
    "auth.login": "User Login",
    "auth.register": "User Registration",
    "auth.logout": "User Logout",
    "auth.login_failed": "Failed Access Attempt",
    "auth.password_change": "Password Changed",
    "auth.password_change_failed": "Failed Access Attempt",
    "auth.password_reset_requested": "Password Reset Requested",
    "auth.password_reset_complete": "Password Reset Completed",
    "file.upload": "File Upload",
    "file.download": "File Download",
    "file.delete": "File Deleted",
    "file.revoke_all": "Access Revoked",
    "share.create": "File Share",
    "share.download": "File Download",
    "share.revoke": "Access Revoked",
    "share.blocked": "Failed Access Attempt",
    "share.unauthorized": "Failed Access Attempt",
    "recipient.download": "File Download",
    "request.received": "Share Request",
    "request.approve": "File Share",
    "request.deny": "Access Revoked",
    "account.profile_update": "Profile Updated",
    "account.ready": "Account Ready",
}


def serialize_log(doc: dict, file_name_lookup: dict | None = None) -> dict:
    action = doc["action"]
    file_id = doc.get("file_id")
    file_name = doc.get("file_name", "")
    if not file_name and file_id and file_name_lookup:
        file_name = file_name_lookup.get(file_id, "")
    return {
        "id": doc["id"],
        "fileId": file_id,
        "fileName": file_name,
        "shareId": doc.get("share_id"),
        "action": action,
        "activityType": ACTIVITY_TYPE_MAP.get(action, action),
        "status": doc.get("status", "info"),
        "actorLabel": doc.get("actor_label", ""),
        "ipAddress": doc.get("ip_address", ""),
        "detail": doc.get("detail", ""),
        "createdAt": doc["created_at"],
    }


def write_log(
    db,
    *,
    user_id: str | None,
    action: str,
    status: str,
    actor_label: str,
    ip_address: str,
    detail: str,
    file_id: str | None = None,
    file_name: str = "",
    share_id: str | None = None,
) -> None:
    if not file_name and file_id:
        f_doc = db.files.find_one({"id": file_id})
        if f_doc:
            file_name = f_doc.get("original_name", "")
    db.access_logs.insert_one(
        {
            "id": f"log-{uuid.uuid4().hex[:12]}",
            "user_id": user_id,
            "file_id": file_id,
            "file_name": file_name[:200],
            "share_id": share_id,
            "action": action,
            "activity_type": ACTIVITY_TYPE_MAP.get(action, action),
            "status": status,
            "actor_label": actor_label[:120],
            "ip_address": ip_address[:64],
            "detail": detail[:400],
            "created_at": utc_now_iso(),
        }
    )


class SecureShareHandler(BaseHTTPRequestHandler):
    server_version = "SecureShare/2.0"

    def log_message(self, format: str, *args) -> None:
        sys.stdout.write(f"[{utc_now_iso()}] {self.address_string()} - {format % args}\n")

    # ---- Response helpers ----

    def _cors_origin(self) -> str:
        origin = self.headers.get("Origin", "")
        if origin in ALLOWED_ORIGINS:
            return origin
        env_origin = os.environ.get("CORS_ORIGIN", "").strip()
        if env_origin and origin == env_origin:
            return origin
        return ""

    def _add_common_headers(self) -> None:
        origin = self._cors_origin()
        if origin:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")
            self.send_header("Access-Control-Allow-Credentials", "true")
            self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")

    def send_json(self, status_code: int, payload: dict) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status_code)
        self._add_common_headers()
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def send_error_json(self, status_code: int, message: str, code: str = "error") -> None:
        self.send_json(status_code, {"error": message, "code": code})

    def send_html(self, status_code: int, html: str) -> None:
        raw = html.encode("utf-8")
        self.send_response(status_code)
        self._add_common_headers()
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def read_json_body(self) -> dict | None:
        length_hdr = self.headers.get("Content-Length", "0")
        try:
            length = int(length_hdr)
        except ValueError:
            self.send_error_json(400, "Invalid Content-Length header.")
            return None
        if length < 0 or length > MAX_JSON_BODY_BYTES:
            self.send_error_json(413, "Request payload exceeds the maximum allowed size (50 MB).")
            return None
        if length == 0:
            return {}
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self.send_error_json(400, "Request body must be valid JSON.")
            return None
        if not isinstance(data, dict):
            self.send_error_json(400, "JSON body must be an object.")
            return None
        return data

    def client_ip(self) -> str:
        forwarded = self.headers.get("X-Forwarded-For", "").split(",")[0].strip()
        return forwarded or self.address_string()

    def get_bearer_token(self) -> str | None:
        auth = self.headers.get("Authorization", "")
        if auth.startswith("Bearer "):
            token = auth[7:].strip()
            return token or None
        return None

    def require_auth(self, db, allowed_roles: set[str] | None = None):
        """Verify JWT signature, expiry, revocation list, and optional role restriction."""
        token = self.get_bearer_token()
        if not token:
            self.send_error_json(401, "Authentication required.", "unauthorized")
            return None, None
        try:
            claims = decode_access_token(token)
        except jwt.ExpiredSignatureError:
            self.send_error_json(401, "Your session has expired. Please sign in again.", "token_expired")
            return None, None
        except jwt.PyJWTError:
            self.send_error_json(401, "Invalid authentication token.", "invalid_token")
            return None, None

        if db.revoked_tokens.find_one({"jti": claims["jti"]}):
            self.send_error_json(401, "This token has been signed out. Please log in again.", "token_revoked")
            return None, None

        user = db.users.find_one({"id": claims["sub"]})
        if not user:
            self.send_error_json(401, "Account no longer exists.", "unauthorized")
            return None, None

        if allowed_roles and user["role"] not in allowed_roles:
            self.send_error_json(
                403,
                f"Access denied. This resource requires role: {', '.join(sorted(allowed_roles))}.",
                "forbidden",
            )
            return None, None

        return user, claims

    # ---- HTTP verbs ----

    def do_OPTIONS(self) -> None:
        self.send_response(204)
        self._add_common_headers()
        self.end_headers()

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        query = parse_qs(parsed.query)

        if path == "/api/health":
            return self.handle_health()
        if path in ("/api/auth/me", "/api/auth/profile"):
            return self.handle_auth_me()
        if path == "/api/users/recipients":
            return self.handle_list_recipients()
        if path == "/api/dashboard/stats":
            return self.handle_dashboard_stats()
        if path == "/api/recipient/dashboard":
            return self.handle_recipient_dashboard()
        if path == "/api/files":
            return self.handle_list_files()
        m_file_dl = re.fullmatch(r"/api/files/([^/]+)/download", path)
        if m_file_dl:
            return self.handle_download_file(unquote(m_file_dl.group(1)))
        m_file_get = re.fullmatch(r"/api/files/([^/]+)", path)
        if m_file_get:
            return self.handle_get_file(unquote(m_file_get.group(1)))
        if path in ("/api/shares", "/api/shares/sent"):
            return self.handle_list_shares()
        if path == "/api/shares/received":
            return self.handle_list_received_shares()
        if path == "/api/share-requests":
            return self.handle_list_share_requests(query)
        m_dl_tok = re.fullmatch(r"/api/download/([^/]+)", path)
        if m_dl_tok:
            return self.handle_get_download_token(unquote(m_dl_tok.group(1)))
        m_share_meta = re.fullmatch(r"/api/s/([^/]+)", path)
        if m_share_meta:
            return self.handle_public_share_info(unquote(m_share_meta.group(1)))
        if path in ("/api/logs", "/api/activity"):
            return self.handle_list_logs(query)

        if path.startswith("/api/"):
            return self.send_error_json(404, "API endpoint not found.", "not_found")

        return self.serve_frontend(path)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"

        if path == "/api/auth/register":
            return self.handle_register()
        if path == "/api/auth/login":
            return self.handle_login()
        if path == "/api/auth/logout":
            return self.handle_logout()
        if path == "/api/auth/forgot-password":
            return self.handle_forgot_password()
        if path == "/api/auth/reset-password":
            return self.handle_reset_password()
        if path == "/api/files/upload":
            return self.handle_upload_file()
        if path == "/api/shares":
            return self.handle_create_share("")
        m_share_create = re.fullmatch(r"/api/files/([^/]+)/share", path)
        if m_share_create:
            return self.handle_create_share(unquote(m_share_create.group(1)))
        m_file_revoke = re.fullmatch(r"/api/files/([^/]+)/revoke-all", path)
        if m_file_revoke:
            return self.handle_revoke_file_shares(unquote(m_file_revoke.group(1)))
        if path == "/api/share-requests":
            return self.handle_create_share_request()
        m_req_approve = re.fullmatch(r"/api/share-requests/([^/]+)/approve", path)
        if m_req_approve:
            return self.handle_approve_share_request(unquote(m_req_approve.group(1)))
        m_req_deny = re.fullmatch(r"/api/share-requests/([^/]+)/deny", path)
        if m_req_deny:
            return self.handle_deny_share_request(unquote(m_req_deny.group(1)))
        m_share_revoke = re.fullmatch(r"/api/shares/([^/]+)/revoke", path)
        if m_share_revoke:
            return self.handle_revoke_share(unquote(m_share_revoke.group(1)))
        m_share_dl = re.fullmatch(r"/api/s/([^/]+)/download", path)
        if m_share_dl:
            return self.handle_public_share_download(unquote(m_share_dl.group(1)))
        if path == "/api/contact":
            return self.handle_contact()

        return self.send_error_json(404, "API endpoint not found.", "not_found")

    def do_PUT(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"

        if path == "/api/auth/profile":
            return self.handle_update_profile()
        if path == "/api/auth/password":
            return self.handle_change_password()

        return self.send_error_json(404, "API endpoint not found.", "not_found")

    def do_DELETE(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"

        m_file_del = re.fullmatch(r"/api/files/([^/]+)", path)
        if m_file_del:
            return self.handle_delete_file(unquote(m_file_del.group(1)))

        return self.send_error_json(404, "API endpoint not found.", "not_found")

    # ---- Health ----

    def handle_health(self) -> None:
        mongo_status = "disconnected"
        try:
            get_db()
            mongo_status = "connected"
        except PyMongoError:
            mongo_status = "disconnected"
        return self.send_json(
            200,
            {
                "status": "ok" if mongo_status == "connected" else "degraded",
                "service": "SecureShare API",
                "database": f"MongoDB ({mongo_status})",
                "auth": "JWT (HS256) + bcrypt",
                "encryption": "AES-256-GCM",
                "serverTime": utc_now_iso(),
            },
        )

    # ---- Auth handlers ----

    def handle_register(self) -> None:
        body = self.read_json_body()
        if body is None:
            return

        full_name = str(body.get("fullName", "")).strip()
        username = str(body.get("username", "")).strip().lower()
        email = str(body.get("email", "")).strip().lower()
        password = str(body.get("password", ""))
        confirm_password = body.get("confirmPassword")
        role = str(body.get("role", "")).strip().lower()

        if len(full_name) < 2:
            return self.send_error_json(400, "Full name must be at least 2 characters.")
        if not USERNAME_RE.match(username):
            return self.send_error_json(
                400,
                "Username must be 3–32 characters and contain only letters, numbers, dots, underscores, or hyphens.",
            )
        if not EMAIL_RE.match(email):
            return self.send_error_json(400, "Please enter a valid email address.")
        pw_issues = validate_password_strength(password)
        if pw_issues:
            return self.send_error_json(
                400,
                f"Password must include {', '.join(pw_issues)}.",
                "weak_password",
            )
        if confirm_password is not None and str(confirm_password) != password:
            return self.send_error_json(400, "Password and Confirm Password do not match.", "password_mismatch")
        if role not in VALID_ROLES:
            return self.send_error_json(400, "Please select a valid role: Owner or Recipient.", "invalid_role")

        db = get_db()
        if db.users.find_one({"email": email}):
            return self.send_error_json(409, "An account with this email address already exists.", "email_exists")
        if db.users.find_one({"username": username}):
            return self.send_error_json(409, "This username is already taken. Please choose another.", "username_exists")

        user_id = f"usr-{uuid.uuid4().hex[:12]}"
        now = utc_now_iso()
        user_doc = {
            "id": user_id,
            "full_name": full_name[:100],
            "username": username,
            "email": email[:160],
            "password_hash": hash_password(password),  # bcrypt hash only; never plain text
            "role": role,
            "created_at": now,
            "updated_at": now,
        }
        try:
            db.users.insert_one(user_doc)
        except DuplicateKeyError:
            return self.send_error_json(409, "Email or username is already registered.", "duplicate_account")

        serialized = serialize_user(user_doc)
        token, _jti, expires_at = create_access_token(serialized)
        write_log(
            db,
            user_id=user_id,
            action="auth.register",
            status="success",
            actor_label=username,
            ip_address=self.client_ip(),
            detail=f"Registered new {role.title()} account with bcrypt + JWT authentication.",
        )

        return self.send_json(201, {"token": token, "expiresAt": expires_at, "user": serialized})

    def handle_login(self) -> None:
        body = self.read_json_body()
        if body is None:
            return

        identifier = str(body.get("identifier", body.get("email", ""))).strip().lower()
        password = str(body.get("password", ""))

        if not identifier or not password:
            return self.send_error_json(400, "Email/Username and password are required.")

        db = get_db()
        user = db.users.find_one({"$or": [{"email": identifier}, {"username": identifier}]})
        if not user or not verify_password(password, user.get("password_hash", "")):
            if user:
                write_log(
                    db,
                    user_id=user["id"],
                    action="auth.login_failed",
                    status="blocked",
                    actor_label=identifier,
                    ip_address=self.client_ip(),
                    detail="Invalid bcrypt password attempt blocked.",
                )
            return self.send_error_json(401, "Invalid email/username or password.", "invalid_credentials")

        serialized = serialize_user(user)
        token, _jti, expires_at = create_access_token(serialized)
        write_log(
            db,
            user_id=user["id"],
            action="auth.login",
            status="success",
            actor_label=user["username"],
            ip_address=self.client_ip(),
            detail=f"Authenticated {user['role'].title()} session issued via JWT.",
        )

        return self.send_json(200, {"token": token, "expiresAt": expires_at, "user": serialized})

    def handle_logout(self) -> None:
        token = self.get_bearer_token()
        if token:
            try:
                claims = decode_access_token(token)
                db = get_db()
                exp_dt = datetime.fromtimestamp(claims["exp"], tz=timezone.utc)
                db.revoked_tokens.update_one(
                    {"jti": claims["jti"]},
                    {
                        "$setOnInsert": {
                            "jti": claims["jti"],
                            "user_id": claims["sub"],
                            "expires_at": exp_dt,
                        }
                    },
                    upsert=True,
                )
                write_log(
                    db,
                    user_id=claims["sub"],
                    action="auth.logout",
                    status="info",
                    actor_label=claims.get("username", ""),
                    ip_address=self.client_ip(),
                    detail="JWT token revoked and session ended.",
                )
            except jwt.PyJWTError:
                pass
        return self.send_json(200, {"ok": True})

    def handle_auth_me(self) -> None:
        db = get_db()
        user, _claims = self.require_auth(db)
        if not user:
            return
        return self.send_json(200, {"user": serialize_user(user)})

    def handle_list_recipients(self) -> None:
        """Owner-only list of registered Recipient accounts for the Sharing Modal."""
        db = get_db()
        user, _claims = self.require_auth(db, allowed_roles={"owner"})
        if not user:
            return
        docs = list(db.users.find({"role": "recipient"}).sort("email", 1))
        return self.send_json(
            200,
            {
                "recipients": [
                    {
                        "id": d["id"],
                        "fullName": d["full_name"],
                        "username": d["username"],
                        "email": d["email"],
                    }
                    for d in docs
                ]
            },
        )

    def handle_forgot_password(self) -> None:
        body = self.read_json_body()
        if body is None:
            return
        email = str(body.get("email", "")).strip().lower()
        if not EMAIL_RE.match(email):
            return self.send_error_json(400, "Please enter a valid email address.")

        db = get_db()
        user = db.users.find_one({"email": email})
        generic_msg = (
            "If an account matches that email address, a password reset link has been generated."
        )
        response_payload = {"ok": True, "message": generic_msg}

        if user:
            raw_token = secrets.token_urlsafe(24)
            expires_at = utc_now() + timedelta(minutes=RESET_TOKEN_TTL_MINUTES)
            db.password_resets.insert_one(
                {
                    "token_hash": hash_reset_token(raw_token),
                    "user_id": user["id"],
                    "used": False,
                    "expires_at": expires_at,
                    "created_at": utc_now_iso(),
                }
            )
            write_log(
                db,
                user_id=user["id"],
                action="auth.password_reset_requested",
                status="info",
                actor_label=user["username"],
                ip_address=self.client_ip(),
                detail="Single-use password reset token generated.",
            )
            # In local dev / without an SMTP server configured, return the token so the flow can be tested end-to-end.
            if not os.environ.get("SMTP_HOST"):
                response_payload["resetToken"] = raw_token
                response_payload["expiresInMinutes"] = RESET_TOKEN_TTL_MINUTES

        return self.send_json(200, response_payload)

    def handle_reset_password(self) -> None:
        body = self.read_json_body()
        if body is None:
            return
        raw_token = str(body.get("token", "")).strip()
        new_password = str(body.get("newPassword", ""))
        confirm_password = body.get("confirmPassword")

        if not raw_token:
            return self.send_error_json(400, "Reset token is required.")
        pw_issues = validate_password_strength(new_password)
        if pw_issues:
            return self.send_error_json(400, f"Password must include {', '.join(pw_issues)}.")
        if confirm_password is not None and str(confirm_password) != new_password:
            return self.send_error_json(400, "Passwords do not match.")

        db = get_db()
        token_hash = hash_reset_token(raw_token)
        rec = db.password_resets.find_one({"token_hash": token_hash, "used": False})
        if not rec:
            return self.send_error_json(400, "Reset token is invalid or has already been used.", "invalid_reset_token")
        exp = parse_iso(rec.get("expires_at"))
        if exp and utc_now() >= exp:
            return self.send_error_json(400, "Reset token has expired. Please request a new one.", "expired_reset_token")

        db.users.update_one(
            {"id": rec["user_id"]},
            {
                "$set": {
                    "password_hash": hash_password(new_password),
                    "updated_at": utc_now_iso(),
                }
            },
        )
        db.password_resets.update_one({"token_hash": token_hash}, {"$set": {"used": True}})
        write_log(
            db,
            user_id=rec["user_id"],
            action="auth.password_reset_complete",
            status="success",
            actor_label="User",
            ip_address=self.client_ip(),
            detail="Password updated with new bcrypt hash.",
        )

        return self.send_json(200, {"ok": True, "message": "Password reset successfully. You can now sign in."})

    # ---- Owner Dashboard ----

    def handle_dashboard_stats(self) -> None:
        db = get_db()
        user, _claims = self.require_auth(db, allowed_roles={"owner"})
        if not user:
            return

        files = list(db.files.find({"owner_id": user["id"]}))
        shares = list(db.share_links.find({"owner_id": user["id"]}))
        active_shares = sum(1 for s in shares if compute_share_status(s) == "active")
        shared_file_ids = {s["file_id"] for s in shares if compute_share_status(s) == "active"}
        total_downloads = sum(s.get("download_count", 0) for s in shares)
        revoked_shares = sum(1 for s in shares if s.get("revoked"))
        pending_requests = db.share_requests.count_documents({"owner_id": user["id"], "status": "pending"})
        blocked_attempts = db.access_logs.count_documents({"user_id": user["id"], "status": "blocked"})
        recent_logs = list(
            db.access_logs.find({"user_id": user["id"]}).sort("created_at", DESCENDING).limit(8)
        )

        return self.send_json(
            200,
            {
                "totalFiles": len(files),
                "totalSharedFiles": len(shared_file_ids),
                "storageBytes": sum(f.get("size_bytes", 0) for f in files),
                "activeShares": active_shares,
                "totalShares": len(shares),
                "revokedShares": revoked_shares,
                "pendingRequests": pending_requests,
                "totalDownloads": total_downloads,
                "blockedAttempts": blocked_attempts,
                "recentLogs": [serialize_log(r) for r in recent_logs],
            },
        )

    # ---- Recipient Dashboard ----

    def handle_recipient_dashboard(self) -> None:
        db = get_db()
        user, _claims = self.require_auth(db, allowed_roles={"recipient"})
        if not user:
            return

        # Strictly isolate to files assigned to this recipient_id (never expose other recipients' shares).
        all_candidates = list(db.share_links.find({}).sort("created_at", DESCENDING))
        share_docs = [
            s for s in all_candidates
            if (s.get("recipient_id") and s.get("recipient_id") == user["id"])
            or (not s.get("recipient_id") and s.get("recipient_email") == user["email"])
        ]

        shared_items = []
        active_count = 0
        notifications = []
        now = utc_now()

        for s in share_docs:
            f_doc = db.files.find_one({"id": s["file_id"]})
            if not f_doc:
                continue
            owner_doc = db.users.find_one({"id": s["owner_id"]})
            item = serialize_share(s, f_doc, owner_doc)
            if item["status"] == "active":
                active_count += 1
                exp_dt = parse_iso(item["expiresAt"])
                if exp_dt and timedelta(0) < (exp_dt - now) <= timedelta(hours=24):
                    notifications.append(
                        {
                            "id": f"notif-exp-{s['id']}",
                            "type": "warning",
                            "title": "Link Expiring Soon",
                            "message": f"'{item['fileName']}' from {item['ownerName'] or 'Owner'} expires soon.",
                            "createdAt": item["expiresAt"],
                        }
                    )
            elif item["status"] == "revoked":
                notifications.append(
                    {
                        "id": f"notif-rev-{s['id']}",
                        "type": "danger",
                        "title": "Access Revoked",
                        "message": f"{item['ownerName'] or 'Owner'} revoked access to '{item['fileName']}'.",
                        "createdAt": s.get("revoked_at") or item["createdAt"],
                    }
                )
            notifications.append(
                {
                    "id": f"notif-shr-{s['id']}",
                    "type": "info",
                    "title": "New File Shared With You",
                    "message": f"{item['ownerName'] or 'Owner'} shared '{item['fileName']}' with you.",
                    "createdAt": item["createdAt"],
                }
            )
            shared_items.append(item)

        # Include resolved access requests as notifications
        req_docs = list(db.share_requests.find({"requester_id": user["id"]}).sort("updated_at", DESCENDING).limit(15))
        for rq in req_docs:
            if rq.get("status") in ("approved", "denied"):
                notifications.append(
                    {
                        "id": f"notif-req-{rq['id']}",
                        "type": "success" if rq["status"] == "approved" else "danger",
                        "title": f"Access Request {rq['status'].title()}",
                        "message": f"Your request for '{rq.get('file_name', 'file')}' was {rq['status']}.",
                        "createdAt": rq.get("updated_at") or rq["created_at"],
                    }
                )

        notifications.sort(key=lambda n: n.get("createdAt") or "", reverse=True)

        recent_logs = list(
            db.access_logs.find({"user_id": user["id"]}).sort("created_at", DESCENDING).limit(40)
        )
        downloaded_files = []
        for lg in recent_logs:
            if lg.get("action") == "recipient.download" and lg.get("status") == "success":
                f_doc = db.files.find_one({"id": lg.get("file_id")}) if lg.get("file_id") else None
                owner_name = ""
                if f_doc:
                    o_doc = db.users.find_one({"id": f_doc["owner_id"]})
                    owner_name = o_doc["full_name"] if o_doc else ""
                downloaded_files.append(
                    {
                        "id": lg["id"],
                        "fileId": lg.get("file_id"),
                        "shareId": lg.get("share_id"),
                        "fileName": f_doc["original_name"] if f_doc else lg.get("detail", "Downloaded file"),
                        "ownerName": owner_name,
                        "fileSize": f_doc["size_bytes"] if f_doc else 0,
                        "downloadedAt": lg["created_at"],
                        "ipAddress": lg.get("ip_address", ""),
                        "detail": lg.get("detail", ""),
                    }
                )

        return self.send_json(
            200,
            {
                "sharedWithMe": shared_items,
                "downloadedFiles": downloaded_files,
                "notifications": notifications[:25],
                "stats": {
                    "totalShared": len(shared_items),
                    "activeLinks": active_count,
                    "downloadsCompleted": len(downloaded_files),
                    "expiredOrRevoked": len(shared_items) - active_count,
                    "unreadNotifications": len(notifications[:25]),
                },
                "recentLogs": [serialize_log(r) for r in recent_logs],
            },
        )

    # ---- Owner File handlers ----

    def handle_list_files(self) -> None:
        db = get_db()
        user, _claims = self.require_auth(db, allowed_roles={"owner"})
        if not user:
            return
        file_docs = list(db.files.find({"owner_id": user["id"]}).sort("created_at", DESCENDING))
        result = []
        for f in file_docs:
            f_shares = list(db.share_links.find({"file_id": f["id"]}))
            active_s = sum(1 for s in f_shares if compute_share_status(s) == "active")
            total_dl = sum(s.get("download_count", 0) for s in f_shares)
            result.append(
                serialize_file(
                    f,
                    active_shares=active_s,
                    total_downloads=total_dl,
                    total_shares=len(f_shares),
                )
            )
        return self.send_json(200, {"files": result})

    def handle_upload_file(self) -> None:
        body = self.read_json_body()
        if body is None:
            return
        db = get_db()
        user, _claims = self.require_auth(db, allowed_roles={"owner"})
        if not user:
            return

        name = sanitize_filename(str(body.get("name", "")))
        mime_type = str(body.get("mimeType", "application/octet-stream"))[:120] or "application/octet-stream"
        iv_b64 = str(body.get("iv", ""))[:128]
        checksum = str(body.get("checksum", ""))[:128]
        client_encrypted = bool(body.get("clientEncrypted", True))
        data_b64 = body.get("encryptedDataBase64")

        if not isinstance(data_b64, str) or not data_b64:
            return self.send_error_json(400, "Encrypted file payload is missing.")
        try:
            blob = base64.b64decode(data_b64, validate=True)
        except (binascii.Error, ValueError):
            return self.send_error_json(400, "Encrypted file payload must be valid base64.")
        if len(blob) == 0:
            return self.send_error_json(400, "File cannot be empty.")
        if len(blob) > MAX_FILE_BYTES:
            return self.send_error_json(413, "File exceeds the 50 MB upload limit.")

        try:
            size_bytes = int(body.get("sizeBytes", len(blob)))
        except (TypeError, ValueError):
            size_bytes = len(blob)
        size_bytes = max(0, size_bytes)

        os.makedirs(STORAGE_DIR, exist_ok=True)
        file_id = f"fil-{uuid.uuid4().hex[:12]}"
        storage_name = f"{uuid.uuid4().hex}.bin"
        dest = os.path.join(STORAGE_DIR, storage_name)
        with open(dest, "wb") as fp:
            fp.write(blob)

        file_doc = {
            "id": file_id,
            "owner_id": user["id"],
            "original_name": name,
            "mime_type": mime_type,
            "size_bytes": size_bytes,
            "encrypted_size": len(blob),
            "storage_name": storage_name,
            "iv_b64": iv_b64,
            "checksum_sha256": checksum,
            "encryption_algo": "AES-256-GCM",
            "client_encrypted": client_encrypted,
            "created_at": utc_now_iso(),
        }
        db.files.insert_one(file_doc)
        write_log(
            db,
            user_id=user["id"],
            file_id=file_id,
            action="file.upload",
            status="success",
            actor_label=user["username"],
            ip_address=self.client_ip(),
            detail=f"Uploaded AES-256-GCM encrypted file '{name}' ({len(blob)} bytes stored).",
        )
        return self.send_json(201, {"file": serialize_file(file_doc)})

    def handle_get_file(self, file_id: str) -> None:
        db = get_db()
        user, _claims = self.require_auth(db, allowed_roles={"owner"})
        if not user:
            return
        doc = db.files.find_one({"id": file_id, "owner_id": user["id"]})
        if not doc:
            return self.send_error_json(404, "File not found.", "not_found")
        f_shares = list(db.share_links.find({"file_id": file_id}))
        active_s = sum(1 for s in f_shares if compute_share_status(s) == "active")
        total_dl = sum(s.get("download_count", 0) for s in f_shares)
        return self.send_json(
            200,
            {
                "file": serialize_file(doc, active_shares=active_s, total_downloads=total_dl, total_shares=len(f_shares)),
                "shares": [serialize_share(s, doc, user) for s in f_shares],
            },
        )

    def handle_list_received_shares(self) -> None:
        db = get_db()
        user, _claims = self.require_auth(db, allowed_roles={"recipient"})
        if not user:
            return
        docs = [
            s for s in db.share_links.find({}).sort("created_at", DESCENDING)
            if (s.get("recipient_id") and s.get("recipient_id") == user["id"])
            or (not s.get("recipient_id") and s.get("recipient_email") == user["email"])
        ]
        items = []
        for s in docs:
            f_doc = db.files.find_one({"id": s["file_id"]})
            if not f_doc:
                continue
            o_doc = db.users.find_one({"id": s["owner_id"]})
            items.append(serialize_share(s, f_doc, o_doc))
        return self.send_json(200, {"shares": items})

    def handle_get_download_token(self, token: str) -> None:
        """GET /api/download/:token alias enforcing strict recipient-only verification."""
        db = get_db()
        user, _claims = self.require_auth(db)
        if not user:
            return
        s_doc = db.share_links.find_one({"token": token})
        if not s_doc:
            return self.send_error_json(404, "This share link does not exist.", "not_found")
        f_doc = db.files.find_one({"id": s_doc["file_id"]})
        if not f_doc:
            return self.send_error_json(404, "Shared file not found.", "not_found")
        is_recipient = (
            (s_doc.get("recipient_id") and user["id"] == s_doc.get("recipient_id"))
            or (not s_doc.get("recipient_id") and s_doc.get("recipient_email") == user["email"])
        )
        if not is_recipient:
            write_log(
                db,
                user_id=s_doc["owner_id"],
                file_id=f_doc["id"],
                share_id=s_doc["id"],
                action="share.unauthorized",
                status="blocked",
                actor_label=user["email"],
                ip_address=self.client_ip(),
                detail=f"Blocked unauthorized GET /api/download by '{user['email']}'.",
            )
            return self.send_error_json(403, "Only the designated recipient can download this file.", "recipient_mismatch")
        status = compute_share_status(s_doc)
        if status != "active":
            return self.send_error_json(403, f"Download denied ({status}).", status)
        blob_path = os.path.join(STORAGE_DIR, f_doc["storage_name"])
        if not os.path.isfile(blob_path):
            return self.send_error_json(404, "File data is missing.", "blob_missing")
        with open(blob_path, "rb") as fp:
            raw = fp.read()
        db.share_links.update_one({"id": s_doc["id"]}, {"$inc": {"download_count": 1}})
        write_log(
            db,
            user_id=s_doc["owner_id"],
            file_id=f_doc["id"],
            share_id=s_doc["id"],
            action="share.download",
            status="success",
            actor_label=user["username"],
            ip_address=self.client_ip(),
            detail=f"Authorized download of '{f_doc['original_name']}'.",
        )
        write_log(
            db,
            user_id=user["id"],
            file_id=f_doc["id"],
            share_id=s_doc["id"],
            action="recipient.download",
            status="success",
            actor_label=user["username"],
            ip_address=self.client_ip(),
            detail=f"Downloaded '{f_doc['original_name']}'.",
        )
        self.send_response(200)
        self._add_common_headers()
        self.send_header("Content-Type", f_doc.get("mime_type") or "application/octet-stream")
        self.send_header("Content-Disposition", f'attachment; filename="{sanitize_filename(f_doc["original_name"])}"')
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def handle_download_file(self, file_id: str) -> None:
        db = get_db()
        user, _claims = self.require_auth(db, allowed_roles={"owner"})
        if not user:
            return
        doc = db.files.find_one({"id": file_id, "owner_id": user["id"]})
        if not doc:
            return self.send_error_json(404, "File not found.", "not_found")
        blob_path = os.path.join(STORAGE_DIR, doc["storage_name"])
        if not os.path.isfile(blob_path):
            return self.send_error_json(404, "Encrypted blob is missing from storage.", "blob_missing")
        with open(blob_path, "rb") as fp:
            blob = fp.read()

        write_log(
            db,
            user_id=user["id"],
            file_id=doc["id"],
            action="file.download",
            status="success",
            actor_label=user["username"],
            ip_address=self.client_ip(),
            detail=f"Owner downloaded encrypted copy of '{doc['original_name']}'.",
        )
        return self.send_json(
            200,
            {
                "file": serialize_file(doc),
                "encryptedDataBase64": base64.b64encode(blob).decode("ascii"),
            },
        )

    def handle_delete_file(self, file_id: str) -> None:
        db = get_db()
        user, _claims = self.require_auth(db, allowed_roles={"owner"})
        if not user:
            return
        doc = db.files.find_one({"id": file_id, "owner_id": user["id"]})
        if not doc:
            return self.send_error_json(404, "File not found.", "not_found")

        blob_path = os.path.join(STORAGE_DIR, doc["storage_name"])
        if os.path.isfile(blob_path):
            os.remove(blob_path)

        db.files.delete_one({"id": file_id})
        db.share_links.delete_many({"file_id": file_id})
        write_log(
            db,
            user_id=user["id"],
            file_id=file_id,
            file_name=doc["original_name"],
            action="file.delete",
            status="info",
            actor_label=user["username"],
            ip_address=self.client_ip(),
            detail=f"Permanently deleted '{doc['original_name']}' and revoked associated links.",
        )
        return self.send_json(200, {"ok": True, "deletedId": file_id})

    def handle_revoke_file_shares(self, file_id: str) -> None:
        """Instantly revoke every active share link belonging to a specific file."""
        db = get_db()
        user, _claims = self.require_auth(db, allowed_roles={"owner"})
        if not user:
            return
        f_doc = db.files.find_one({"id": file_id, "owner_id": user["id"]})
        if not f_doc:
            return self.send_error_json(404, "File not found.", "not_found")

        active_links = [
            s for s in db.share_links.find({"file_id": file_id, "owner_id": user["id"]})
            if not s.get("revoked")
        ]
        now = utc_now_iso()
        for link in active_links:
            db.share_links.update_one(
                {"id": link["id"]},
                {"$set": {"revoked": True, "access_status": "revoked", "revoked_at": now}},
            )
        write_log(
            db,
            user_id=user["id"],
            file_id=file_id,
            action="file.revoke_all",
            status="info",
            actor_label=user["username"],
            ip_address=self.client_ip(),
            detail=f"Revoked {len(active_links)} share link(s) for '{f_doc['original_name']}'.",
        )
        return self.send_json(200, {"ok": True, "fileId": file_id, "revokedCount": len(active_links)})

    # ---- Profile & Password Settings ----

    def handle_update_profile(self) -> None:
        body = self.read_json_body()
        if body is None:
            return
        db = get_db()
        user, _claims = self.require_auth(db)
        if not user:
            return

        full_name = str(body.get("fullName", user["full_name"])).strip()
        username = str(body.get("username", user["username"])).strip().lower()

        if len(full_name) < 2:
            return self.send_error_json(400, "Full name must be at least 2 characters.")
        if not USERNAME_RE.match(username):
            return self.send_error_json(
                400,
                "Username must be 3–32 characters (letters, numbers, dots, underscores, hyphens).",
            )
        if username != user["username"] and db.users.find_one({"username": username}):
            return self.send_error_json(409, "That username is already taken.", "username_exists")

        now = utc_now_iso()
        db.users.update_one(
            {"id": user["id"]},
            {"$set": {"full_name": full_name[:100], "username": username, "updated_at": now}},
        )
        updated = db.users.find_one({"id": user["id"]})
        serialized = serialize_user(updated)
        new_token, _jti, expires_at = create_access_token(serialized)
        write_log(
            db,
            user_id=user["id"],
            action="account.profile_update",
            status="info",
            actor_label=username,
            ip_address=self.client_ip(),
            detail="Updated account profile details.",
        )
        return self.send_json(200, {"user": serialized, "token": new_token, "expiresAt": expires_at})

    def handle_change_password(self) -> None:
        body = self.read_json_body()
        if body is None:
            return
        db = get_db()
        user, _claims = self.require_auth(db)
        if not user:
            return

        current_password = str(body.get("currentPassword", ""))
        new_password = str(body.get("newPassword", ""))
        confirm_password = str(body.get("confirmPassword", ""))

        if not verify_password(current_password, user.get("password_hash", "")):
            write_log(
                db,
                user_id=user["id"],
                action="auth.password_change_failed",
                status="blocked",
                actor_label=user["username"],
                ip_address=self.client_ip(),
                detail="Incorrect current password provided during password change.",
            )
            return self.send_error_json(403, "Current password is incorrect.", "invalid_password")

        pw_issues = validate_password_strength(new_password)
        if pw_issues:
            return self.send_error_json(400, f"New password must include {', '.join(pw_issues)}.")
        if new_password != confirm_password:
            return self.send_error_json(400, "New password and confirmation do not match.")

        db.users.update_one(
            {"id": user["id"]},
            {"$set": {"password_hash": hash_password(new_password), "updated_at": utc_now_iso()}},
        )
        write_log(
            db,
            user_id=user["id"],
            action="auth.password_change",
            status="success",
            actor_label=user["username"],
            ip_address=self.client_ip(),
            detail="Account password updated and re-hashed with bcrypt.",
        )
        return self.send_json(200, {"ok": True, "message": "Password changed successfully."})

    # ---- Share Requests ----

    def handle_list_share_requests(self, query: dict) -> None:
        db = get_db()
        user, _claims = self.require_auth(db, allowed_roles={"owner"})
        if not user:
            return
        status_filter = query.get("status", [""])[0].strip().lower()
        flt = {"owner_id": user["id"]}
        if status_filter in ("pending", "approved", "denied"):
            flt["status"] = status_filter
        docs = list(db.share_requests.find(flt).sort("created_at", DESCENDING))
        items = []
        for r in docs:
            f_doc = db.files.find_one({"id": r["file_id"]})
            items.append(serialize_share_request(r, f_doc))
        return self.send_json(200, {"requests": items})

    def handle_create_share_request(self) -> None:
        body = self.read_json_body()
        if body is None:
            return
        db = get_db()
        user, _claims = self.require_auth(db, allowed_roles={"recipient"})
        if not user:
            return

        share_token = str(body.get("shareToken", "")).strip()
        file_id = str(body.get("fileId", "")).strip()
        message = str(body.get("message", "")).strip()[:400]

        f_doc = None
        if share_token:
            s_doc = db.share_links.find_one({"token": share_token})
            if not s_doc:
                return self.send_error_json(404, "No file found for that share token.")
            f_doc = db.files.find_one({"id": s_doc["file_id"]})
        elif file_id:
            f_doc = db.files.find_one({"id": file_id})
        if not f_doc:
            return self.send_error_json(404, "Requested file was not found.")

        req_id = f"req-{uuid.uuid4().hex[:12]}"
        now = utc_now_iso()
        req_doc = {
            "id": req_id,
            "file_id": f_doc["id"],
            "file_name": f_doc["original_name"],
            "owner_id": f_doc["owner_id"],
            "requester_id": user["id"],
            "requester_name": user["full_name"],
            "requester_email": user["email"],
            "message": message or "Requesting access to download this encrypted file.",
            "status": "pending",
            "response_note": "",
            "created_share_id": None,
            "created_share_token": None,
            "created_at": now,
            "updated_at": now,
        }
        db.share_requests.insert_one(req_doc)
        write_log(
            db,
            user_id=f_doc["owner_id"],
            file_id=f_doc["id"],
            action="request.received",
            status="info",
            actor_label=user["email"],
            ip_address=self.client_ip(),
            detail=f"{user['full_name']} requested access to '{f_doc['original_name']}'.",
        )
        return self.send_json(201, {"request": serialize_share_request(req_doc, f_doc)})

    def handle_approve_share_request(self, req_id: str) -> None:
        body = self.read_json_body()
        if body is None:
            return
        db = get_db()
        user, _claims = self.require_auth(db, allowed_roles={"owner"})
        if not user:
            return
        req_doc = db.share_requests.find_one({"id": req_id, "owner_id": user["id"]})
        if not req_doc:
            return self.send_error_json(404, "Share request not found.")
        if req_doc.get("status") != "pending":
            return self.send_error_json(400, f"This request is already {req_doc.get('status')}.")

        f_doc = db.files.find_one({"id": req_doc["file_id"]})
        if not f_doc:
            return self.send_error_json(404, "The associated file no longer exists.")

        try:
            expires_hours = float(body.get("expiresInHours", 24))
            expires_hours = max(1, min(expires_hours, 24 * 365))
        except (TypeError, ValueError):
            expires_hours = 24
        try:
            max_downloads = int(body.get("maxDownloads", 3))
            max_downloads = max(1, min(max_downloads, 1000))
        except (TypeError, ValueError):
            max_downloads = 3

        share_id = f"shr-{uuid.uuid4().hex[:12]}"
        token = secrets.token_urlsafe(32)
        expires_at = (
            (utc_now() + timedelta(hours=expires_hours))
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z")
        )
        now = utc_now_iso()
        share_doc = {
            "id": share_id,
            "token": token,
            "file_id": f_doc["id"],
            "owner_id": user["id"],
            "recipient_id": req_doc.get("requester_id", ""),
            "recipient_name": req_doc.get("requester_name", ""),
            "recipient_email": req_doc["requester_email"],
            "label": f"Approved for {req_doc['requester_name']}",
            "message": f"Access approved by {user['full_name']}.",
            "passcode_hash": None,
            "max_downloads": max_downloads,
            "download_count": 0,
            "expires_at": expires_at,
            "access_status": "active",
            "revoked": False,
            "revoked_at": None,
            "created_at": now,
        }
        db.share_links.insert_one(share_doc)

        note = str(body.get("responseNote", "Approved and shared via your Recipient Dashboard.")).strip()[:200]
        db.share_requests.update_one(
            {"id": req_id},
            {
                "$set": {
                    "status": "approved",
                    "response_note": note,
                    "created_share_id": share_id,
                    "created_share_token": token,
                    "updated_at": now,
                }
            },
        )
        write_log(
            db,
            user_id=user["id"],
            file_id=f_doc["id"],
            share_id=share_id,
            action="request.approve",
            status="success",
            actor_label=user["username"],
            ip_address=self.client_ip(),
            detail=f"Approved access for {req_doc['requester_email']} to '{f_doc['original_name']}'.",
        )
        updated = db.share_requests.find_one({"id": req_id})
        return self.send_json(
            200,
            {
                "request": serialize_share_request(updated, f_doc),
                "share": serialize_share(share_doc, f_doc, user),
            },
        )

    def handle_deny_share_request(self, req_id: str) -> None:
        body = self.read_json_body()
        if body is None:
            return
        db = get_db()
        user, _claims = self.require_auth(db, allowed_roles={"owner"})
        if not user:
            return
        req_doc = db.share_requests.find_one({"id": req_id, "owner_id": user["id"]})
        if not req_doc:
            return self.send_error_json(404, "Share request not found.")
        if req_doc.get("status") != "pending":
            return self.send_error_json(400, f"This request is already {req_doc.get('status')}.")

        note = str(body.get("responseNote", "Request declined by file owner.")).strip()[:200]
        now = utc_now_iso()
        db.share_requests.update_one(
            {"id": req_id},
            {"$set": {"status": "denied", "response_note": note, "updated_at": now}},
        )
        f_doc = db.files.find_one({"id": req_doc["file_id"]})
        write_log(
            db,
            user_id=user["id"],
            file_id=req_doc["file_id"],
            action="request.deny",
            status="blocked",
            actor_label=user["username"],
            ip_address=self.client_ip(),
            detail=f"Denied access request from {req_doc['requester_email']} for '{req_doc.get('file_name', 'file')}'.",
        )
        updated = db.share_requests.find_one({"id": req_id})
        return self.send_json(200, {"request": serialize_share_request(updated, f_doc)})

    # ---- Share link handlers ----

    def handle_create_share(self, file_id: str) -> None:
        body = self.read_json_body()
        if body is None:
            return
        db = get_db()
        user, _claims = self.require_auth(db, allowed_roles={"owner"})
        if not user:
            return

        target_file_id = str(body.get("fileId") or file_id).strip()
        f_doc = db.files.find_one({"id": target_file_id, "owner_id": user["id"]})
        if not f_doc:
            return self.send_error_json(404, "File not found or you do not own this file.", "not_found")

        # Require a registered Recipient account so access can be strictly enforced by recipient_id.
        recipient_email = str(body.get("recipientEmail", "")).strip().lower()
        recipient_id = str(body.get("recipientId", "")).strip()
        recipient_doc = None
        if recipient_id:
            recipient_doc = db.users.find_one({"id": recipient_id, "role": "recipient"})
        elif recipient_email:
            if not EMAIL_RE.match(recipient_email):
                return self.send_error_json(400, "Please enter a valid recipient email address.")
            recipient_doc = db.users.find_one({"email": recipient_email, "role": "recipient"})
        else:
            return self.send_error_json(
                400,
                "Please select a registered recipient email address.",
                "recipient_required",
            )

        if not recipient_doc:
            return self.send_error_json(
                404,
                "No registered Recipient account found for that email address.",
                "recipient_not_found",
            )

        label = str(body.get("label", "")).strip()[:80]
        message = str(body.get("message", "")).strip()[:500]

        max_downloads = body.get("maxDownloads")
        if max_downloads in ("", None, 0, "0"):
            return self.send_error_json(
                400,
                "Please specify a maximum download limit between 1 and 10,000.",
                "invalid_download_limit",
            )
        try:
            max_downloads_int = int(max_downloads)
            if max_downloads_int < 1 or max_downloads_int > 10000:
                raise ValueError
        except (TypeError, ValueError):
            return self.send_error_json(400, "Max downloads must be between 1 and 10,000.")

        # Accept explicit ISO expiresAt OR expiresInHours fallback.
        expires_at = None
        raw_expires_at = body.get("expiresAt")
        if raw_expires_at:
            parsed_exp = parse_iso(str(raw_expires_at))
            if not parsed_exp:
                return self.send_error_json(400, "Invalid expiry date and time format.", "invalid_expiry")
            if parsed_exp <= utc_now():
                return self.send_error_json(400, "Expiry date and time must be in the future.", "invalid_expiry")
            expires_at = parsed_exp.replace(microsecond=0).isoformat().replace("+00:00", "Z")
        else:
            expires_hours = body.get("expiresInHours")
            if expires_hours in ("", None, 0, "0"):
                return self.send_error_json(400, "Please choose an expiry date and time.", "invalid_expiry")
            try:
                hours_num = float(expires_hours)
                if hours_num <= 0 or hours_num > 24 * 365:
                    raise ValueError
            except (TypeError, ValueError):
                return self.send_error_json(400, "Expiration must be between 1 hour and 1 year.")
            expires_at = (
                (utc_now() + timedelta(hours=hours_num))
                .replace(microsecond=0)
                .isoformat()
                .replace("+00:00", "Z")
            )

        passcode = str(body.get("passcode", "")).strip()
        pc_hash = None
        if passcode:
            if len(passcode) < 4:
                return self.send_error_json(400, "Link passcode must be at least 4 characters.")
            pc_hash = hash_password(passcode)

        share_id = f"shr-{uuid.uuid4().hex[:12]}"
        # 256-bit cryptographically random URL-safe sharing token
        token = secrets.token_urlsafe(32)
        share_doc = {
            "id": share_id,
            "token": token,
            "file_id": f_doc["id"],
            "owner_id": user["id"],
            "recipient_id": recipient_doc["id"],
            "recipient_name": recipient_doc["full_name"],
            "recipient_email": recipient_doc["email"],
            "label": label,
            "message": message,
            "passcode_hash": pc_hash,
            "max_downloads": max_downloads_int,
            "download_count": 0,
            "expires_at": expires_at,
            "access_status": "active",
            "revoked": False,
            "revoked_at": None,
            "created_at": utc_now_iso(),
        }
        db.share_links.insert_one(share_doc)

        write_log(
            db,
            user_id=user["id"],
            file_id=f_doc["id"],
            share_id=share_id,
            action="share.create",
            status="success",
            actor_label=user["username"],
            ip_address=self.client_ip(),
            detail=(
                f"Shared '{f_doc['original_name']}' exclusively with {recipient_doc['email']} "
                f"(expires {expires_at}, limit {max_downloads_int})."
            ),
        )
        return self.send_json(201, {"share": serialize_share(share_doc, f_doc, user)})

    def handle_list_shares(self) -> None:
        db = get_db()
        user, _claims = self.require_auth(db, allowed_roles={"owner"})
        if not user:
            return
        share_docs = list(db.share_links.find({"owner_id": user["id"]}).sort("created_at", DESCENDING))
        items = []
        for s in share_docs:
            f_doc = db.files.find_one({"id": s["file_id"]})
            items.append(serialize_share(s, f_doc, user))
        return self.send_json(200, {"shares": items})

    def handle_revoke_share(self, share_id: str) -> None:
        db = get_db()
        user, _claims = self.require_auth(db, allowed_roles={"owner"})
        if not user:
            return
        s_doc = db.share_links.find_one({"id": share_id, "owner_id": user["id"]})
        if not s_doc:
            return self.send_error_json(404, "Share link not found.", "not_found")
        f_doc = db.files.find_one({"id": s_doc["file_id"]})
        if not s_doc.get("revoked"):
            now = utc_now_iso()
            db.share_links.update_one(
                {"id": share_id},
                {"$set": {"revoked": True, "access_status": "revoked", "revoked_at": now}},
            )
            s_doc["revoked"] = True
            s_doc["access_status"] = "revoked"
            s_doc["revoked_at"] = now
            write_log(
                db,
                user_id=user["id"],
                file_id=s_doc["file_id"],
                share_id=share_id,
                action="share.revoke",
                status="info",
                actor_label=user["username"],
                ip_address=self.client_ip(),
                detail=f"Instantly revoked share link for '{f_doc['original_name'] if f_doc else 'file'}'.",
            )
        return self.send_json(200, {"share": serialize_share(s_doc, f_doc, user)})

    def handle_public_share_info(self, token: str) -> None:
        """Strictly protected share link inspection: requires JWT & authorized recipient (or owner)."""
        db = get_db()
        user, _claims = self.require_auth(db)
        if not user:
            return
        s_doc = db.share_links.find_one({"token": token})
        if not s_doc:
            return self.send_error_json(404, "This share link does not exist or has been removed.", "not_found")
        f_doc = db.files.find_one({"id": s_doc["file_id"]})
        if not f_doc:
            return self.send_error_json(404, "The shared file has been removed.", "not_found")

        is_owner = user["id"] == s_doc["owner_id"]
        is_authorized_recipient = (
            (s_doc.get("recipient_id") and user["id"] == s_doc.get("recipient_id"))
            or (not s_doc.get("recipient_id") and s_doc.get("recipient_email") == user["email"])
        )
        if not is_owner and not is_authorized_recipient:
            write_log(
                db,
                user_id=s_doc["owner_id"],
                file_id=f_doc["id"],
                share_id=s_doc["id"],
                action="share.unauthorized",
                status="blocked",
                actor_label=user["email"],
                ip_address=self.client_ip(),
                detail=f"Blocked unauthorized user '{user['email']}' from viewing share link for '{f_doc['original_name']}'.",
            )
            return self.send_error_json(
                403,
                "Access denied. This secure link is restricted to the designated recipient only.",
                "recipient_mismatch",
            )

        owner_doc = db.users.find_one({"id": s_doc["owner_id"]})
        status = compute_share_status(s_doc)
        return self.send_json(
            200,
            {
                "share": {
                    "token": s_doc["token"],
                    "ownerId": s_doc["owner_id"],
                    "ownerName": owner_doc["full_name"] if owner_doc else "File Owner",
                    "recipientId": s_doc.get("recipient_id", ""),
                    "recipientEmail": s_doc.get("recipient_email", ""),
                    "label": s_doc.get("label", ""),
                    "message": s_doc.get("message", ""),
                    "fileName": f_doc["original_name"],
                    "mimeType": f_doc["mime_type"],
                    "sizeBytes": f_doc["size_bytes"],
                    "encryptionAlgo": f_doc.get("encryption_algo", "AES-256-GCM"),
                    "clientEncrypted": bool(f_doc.get("client_encrypted", True)),
                    "checksum": f_doc.get("checksum_sha256", ""),
                    "hasPasscode": bool(s_doc.get("passcode_hash")),
                    "maxDownloads": s_doc.get("max_downloads"),
                    "downloadCount": s_doc.get("download_count", 0),
                    "remainingDownloads": (
                        max(0, s_doc["max_downloads"] - s_doc.get("download_count", 0))
                        if s_doc.get("max_downloads") is not None
                        else None
                    ),
                    "expiresAt": s_doc.get("expires_at"),
                    "accessStatus": status,
                    "status": status,
                    "canDownload": is_authorized_recipient and status == "active",
                }
            },
        )

    def handle_public_share_download(self, token: str) -> None:
        """Strictly backend-enforced recipient-only download."""
        body = self.read_json_body()
        if body is None:
            return
        passcode = str(body.get("passcode", ""))
        db = get_db()
        user, _claims = self.require_auth(db)
        if not user:
            return

        s_doc = db.share_links.find_one({"token": token})
        if not s_doc:
            return self.send_error_json(404, "This share link does not exist.", "not_found")
        f_doc = db.files.find_one({"id": s_doc["file_id"]})
        if not f_doc:
            return self.send_error_json(404, "The shared file is no longer available.", "not_found")

        actor_label = user["username"]
        recipient_user = user

        # Enforce recipient-only authorization on the backend.
        is_authorized_recipient = (
            (s_doc.get("recipient_id") and user["id"] == s_doc.get("recipient_id"))
            or (not s_doc.get("recipient_id") and s_doc.get("recipient_email") == user["email"])
        )
        if not is_authorized_recipient:
            write_log(
                db,
                user_id=s_doc["owner_id"],
                file_id=f_doc["id"],
                share_id=s_doc["id"],
                action="share.unauthorized",
                status="blocked",
                actor_label=user["email"],
                ip_address=self.client_ip(),
                detail=f"Blocked unauthorized download by '{user['email']}' on '{f_doc['original_name']}'.",
            )
            return self.send_error_json(
                403,
                "Access denied. Only the designated recipient can download this file.",
                "recipient_mismatch",
            )

        status = compute_share_status(s_doc)
        if status != "active":
            messages = {
                "revoked": "Access to this file has been revoked by the owner.",
                "expired": "This share link has expired.",
                "limit_reached": "This share link has reached its maximum download limit.",
            }
            write_log(
                db,
                user_id=s_doc["owner_id"],
                file_id=f_doc["id"],
                share_id=s_doc["id"],
                action="share.blocked",
                status="blocked",
                actor_label=actor_label,
                ip_address=self.client_ip(),
                detail=f"Blocked download on '{f_doc['original_name']}' ({status}).",
            )
            return self.send_error_json(403, messages.get(status, "Access denied."), status)

        if s_doc.get("passcode_hash"):
            if not passcode or not verify_password(passcode, s_doc["passcode_hash"]):
                write_log(
                    db,
                    user_id=s_doc["owner_id"],
                    file_id=f_doc["id"],
                    share_id=s_doc["id"],
                    action="share.blocked",
                    status="blocked",
                    actor_label=actor_label,
                    ip_address=self.client_ip(),
                    detail=f"Invalid passcode attempt on '{f_doc['original_name']}'.",
                )
                return self.send_error_json(403, "Incorrect passcode for this secure link.", "invalid_passcode")

        blob_path = os.path.join(STORAGE_DIR, f_doc["storage_name"])
        if not os.path.isfile(blob_path):
            return self.send_error_json(404, "File data is no longer available.", "blob_missing")
        with open(blob_path, "rb") as fp:
            blob = fp.read()

        new_count = s_doc.get("download_count", 0) + 1
        update_fields = {"$inc": {"download_count": 1}}
        if s_doc.get("max_downloads") is not None and new_count >= s_doc["max_downloads"]:
            update_fields["$set"] = {"access_status": "limit_reached"}
        db.share_links.update_one({"id": s_doc["id"]}, update_fields)
        write_log(
            db,
            user_id=s_doc["owner_id"],
            file_id=f_doc["id"],
            share_id=s_doc["id"],
            action="share.download",
            status="success",
            actor_label=actor_label,
            ip_address=self.client_ip(),
            detail=f"Authorized download #{new_count} of '{f_doc['original_name']}'.",
        )
        if recipient_user and recipient_user["id"] != s_doc["owner_id"]:
            write_log(
                db,
                user_id=recipient_user["id"],
                file_id=f_doc["id"],
                share_id=s_doc["id"],
                action="recipient.download",
                status="success",
                actor_label=recipient_user["username"],
                ip_address=self.client_ip(),
                detail=f"Downloaded shared file '{f_doc['original_name']}'.",
            )

        return self.send_json(
            200,
            {
                "fileName": f_doc["original_name"],
                "mimeType": f_doc["mime_type"],
                "sizeBytes": f_doc["size_bytes"],
                "iv": f_doc.get("iv_b64", ""),
                "checksum": f_doc.get("checksum_sha256", ""),
                "encryptionAlgo": f_doc.get("encryption_algo", "AES-256-GCM"),
                "clientEncrypted": bool(f_doc.get("client_encrypted", True)),
                "downloadCount": new_count,
                "maxDownloads": s_doc.get("max_downloads"),
                "encryptedDataBase64": base64.b64encode(blob).decode("ascii"),
            },
        )

    # ---- Logs & Contact ----

    def handle_list_logs(self, query: dict) -> None:
        """Strictly Owner-only access logs scoped solely to the authenticated Owner's files/account."""
        try:
            limit = max(1, min(int(query.get("limit", ["100"])[0]), 500))
        except ValueError:
            limit = 100
        status_filter = query.get("status", [""])[0].strip().lower()
        activity_filter = query.get("activityType", [""])[0].strip().lower()
        search_q = query.get("q", [""])[0].strip().lower()

        db = get_db()
        user, _claims = self.require_auth(db, allowed_roles={"owner"})
        if not user:
            return

        owner_files = list(db.files.find({"owner_id": user["id"]}))
        file_name_lookup = {f["id"]: f.get("original_name", "") for f in owner_files}

        # Only return logs belonging to this owner (never other owners' accounts or files).
        all_owner_logs = list(db.access_logs.find({"user_id": user["id"]}).sort("created_at", DESCENDING))
        serialized = [serialize_log(r, file_name_lookup) for r in all_owner_logs]

        filtered = []
        for item in serialized:
            if status_filter in ("success", "blocked", "info") and item["status"] != status_filter:
                continue
            if activity_filter and item["activityType"].lower() != activity_filter:
                continue
            if search_q:
                haystack = " ".join(
                    [
                        item["actorLabel"],
                        item["activityType"],
                        item["action"],
                        item["fileName"],
                        item["ipAddress"],
                        item["detail"],
                    ]
                ).lower()
                if search_q not in haystack:
                    continue
            filtered.append(item)

        return self.send_json(200, {"logs": filtered[:limit], "total": len(filtered)})

    def handle_contact(self) -> None:
        body = self.read_json_body()
        if body is None:
            return
        name = str(body.get("name", "")).strip()
        email = str(body.get("email", "")).strip().lower()
        subject = str(body.get("subject", "General Inquiry")).strip()
        message = str(body.get("message", "")).strip()

        if len(name) < 2:
            return self.send_error_json(400, "Please provide your name.")
        if not EMAIL_RE.match(email):
            return self.send_error_json(400, "Please provide a valid email address.")
        if len(message) < 10:
            return self.send_error_json(400, "Please write a message of at least 10 characters.")

        msg_id = f"msg-{uuid.uuid4().hex[:10]}"
        get_db().contact_messages.insert_one(
            {
                "id": msg_id,
                "name": name[:100],
                "email": email[:160],
                "subject": subject[:140],
                "message": message[:2000],
                "created_at": utc_now_iso(),
            }
        )
        return self.send_json(
            201,
            {
                "ok": True,
                "ticketId": msg_id,
                "message": "Thank you for contacting SecureShare. Our security team will respond within 1 business day.",
            },
        )

    # ---- Frontend static serving ----

    def serve_frontend(self, path: str) -> None:
        if os.path.isdir(FRONTEND_DIST):
            rel = path.lstrip("/")
            candidate = os.path.realpath(os.path.join(FRONTEND_DIST, rel))
            dist_real = os.path.realpath(FRONTEND_DIST)
            if candidate.startswith(dist_real) and os.path.isfile(candidate):
                ctype, _ = mimetypes.guess_type(candidate)
                with open(candidate, "rb") as fp:
                    raw = fp.read()
                self.send_response(200)
                self._add_common_headers()
                self.send_header("Content-Type", ctype or "application/octet-stream")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            index_file = os.path.join(FRONTEND_DIST, "index.html")
            if os.path.isfile(index_file):
                with open(index_file, "r", encoding="utf-8") as fp:
                    return self.send_html(200, fp.read())

        return self.send_html(
            200,
            """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>SecureShare API v2 Running</title>
  <style>
    body { margin: 0; font-family: system-ui, sans-serif; background: #071324; color: #f4f8fb; display: grid; place-items: center; min-height: 100vh; padding: 24px; }
    .card { max-width: 560px; background: #0d1f38; border: 1px solid rgba(45,212,191,0.28); border-radius: 16px; padding: 32px; }
    h1 { margin: 0 0 12px; font-size: 24px; color: #2dd4bf; }
    p { line-height: 1.6; color: #c7d6e6; }
    code { background: rgba(20,184,166,0.14); color: #5eead4; padding: 2px 7px; border-radius: 6px; }
    a { color: #2dd4bf; }
  </style>
</head>
<body>
  <div class="card">
    <h1>SecureShare API v2 (MongoDB + bcrypt + JWT)</h1>
    <p>Health check: <a href="/api/health">/api/health</a></p>
    <p>Start the React.js frontend with <code>cd frontend &amp;&amp; npm install &amp;&amp; npm run dev</code></p>
  </div>
</body>
</html>""",
        )


def run_server() -> None:
    try:
        init_db()
    except PyMongoError as exc:
        print(f"ERROR: Could not connect to MongoDB: {exc}")
        print("Ensure MongoDB is running or configure MONGO_URI in backend/.env (see backend/.env.example).")
        sys.exit(1)

    port = int(os.environ.get("PORT", "5000"))
    host = os.environ.get("HOST", "127.0.0.1")
    server = ThreadingHTTPServer((host, port), SecureShareHandler)
    print(f"SecureShare API v2 (MongoDB + bcrypt + JWT) listening on http://{host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down SecureShare API server.")
    finally:
        server.server_close()


if __name__ == "__main__":
    run_server()
