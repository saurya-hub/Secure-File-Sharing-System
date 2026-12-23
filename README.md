# SecureShare — Secure File Sharing System

A full-stack SaaS web application for encrypting, uploading, storing, and sharing files with granular access control—built with **React.js, HTML5, CSS3, JavaScript (Web Crypto API)** and a **Python REST API powered by MongoDB, bcrypt, and JWT**.

## Architecture & Authentication

- **Database**: **MongoDB** (`pymongo`) storing `users`, `files`, `share_links`, `access_logs`, `revoked_tokens`, `password_resets`, and `contact_messages` with unique and TTL indexes.
- **Password Hashing**: **bcrypt** (12 rounds, unique per-user salt). Plain-text passwords are never stored or returned.
- **Authentication**: Signed **HS256 JWT** tokens with role claims (`owner` | `recipient`), expiration, and a MongoDB revocation list on logout.
- **Role-Based Route Protection**:
  - Dedicated pages: `/login`, `/register`, `/forgot-password`
  - Protected routes: `/owner/dashboard` (`owner` only) and `/recipient/dashboard` (`recipient` only)
  - Both frontend (`ProtectedRoute`) and backend (`require_auth`) enforce authentication and role authorization.
- **Encryption**: Client-side zero-knowledge **AES-256-GCM** encryption via the Web Crypto API.

## Demo Accounts

Automatically seeded into MongoDB on first startup (bcrypt hashed):

| Role | Email | Username | Password | Dashboard |
| :--- | :--- | :--- | :--- | :--- |
| **Owner** | `owner@secureshare.io` | `owner_demo` | `Owner@2026!` | `/owner/dashboard` |
| **Recipient** | `recipient@secureshare.io` | `recipient_demo` | `Recipient@2026!` | `/recipient/dashboard` |

## Setup & Running Locally

### 1. Configure MongoDB & Environment

Copy `backend/.env.example` to `backend/.env` and set your MongoDB URI (local MongoDB or MongoDB Atlas) and a strong `JWT_SECRET`:

```powershell
Copy-Item backend\.env.example backend\.env
```

### 2. Install & Run Backend API

```powershell
pip install -r backend/requirements.txt
python backend/app.py
```

API runs at `http://127.0.0.1:5000` (health check: `http://127.0.0.1:5000/api/health`).

### 3. Install & Run React.js Frontend

> Requires [Node.js LTS](https://nodejs.org/) installed locally.

```powershell
cd frontend
npm install
npm run dev
```

Open `http://localhost:5173`. Vite proxies `/api/*` requests to `http://127.0.0.1:5000`.

## Node.js + Multer + AES-256-GCM File Upload Server (`server/`)

The dedicated multipart file upload backend uses **Express**, **Multer (`memoryStorage`)**, Node.js **`crypto` (AES-256-GCM)**, **JWT** authentication (`owner` role required), and **Mongoose (MongoDB)**.

### Configure & Run Upload Server

```powershell
Copy-Item server\.env.example server\.env
# Generate a 256-bit hex encryption key (64 hex chars):
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
# Put it in server/.env as ENCRYPTION_KEY=... and set MONGO_URI & JWT_SECRET

cd server
npm install
npm start
```

### Upload Validation & Security Rules

- **Authentication**: Requires valid HS256 JWT **and** `role === "owner"` (`401` unauthenticated, `403` non-owner).
- **Size Limit**: Default `25 MB` per file (`MAX_FILE_SIZE_MB`), max `10` files per request (`MAX_FILES_PER_REQUEST`).
- **Allowed Extensions**: `.pdf`, `.txt`, `.csv`, `.json`, `.png`, `.jpg`, `.jpeg`, `.webp`, `.gif`, `.doc`, `.docx`, `.xls`, `.xlsx`, `.ppt`, `.pptx`, `.zip`.
- **Blocked Extensions**: `.exe`, `.bat`, `.cmd`, `.sh`, `.ps1`, `.js`, `.php`, `.py`, `.jar`, `.dll`, `.msi`, `.html`, `.svg`, etc.
- **Encryption**: Files are held in RAM by Multer, encrypted via **AES-256-GCM** with a unique random 12-byte IV + auth tag, written strictly as `<uuid>.enc` blobs in `server/uploads/encrypted/`, and indexed with metadata in MongoDB.
- **Real Upload Progress & Cancel**: Frontend `MultiFileUploader` uses `XMLHttpRequest.upload.onprogress` and `xhr.abort()` (no fake progress timers or demo files).

## API Endpoints

| Method | Endpoint | Access | Description |
| :--- | :--- | :---: | :--- |
| `GET` | `/api/health` | Public | API & MongoDB health check |
| `POST` | `/api/auth/register` | Public | Register `owner` or `recipient` (bcrypt + JWT) |
| `POST` | `/api/auth/login` | Public | Login with email or username (JWT) |
| `POST` | `/api/auth/logout` | JWT | Revoke current JWT `jti` |
| `GET` | `/api/auth/me` | JWT | Fetch authenticated user profile |
| `POST` | `/api/auth/forgot-password` | Public | Generate single-use SHA-256 hashed reset token |
| `POST` | `/api/auth/reset-password` | Public | Reset password & re-hash with bcrypt |
| `GET` | `/api/dashboard/stats` | Owner JWT | Owner vault statistics |
| `GET` | `/api/recipient/dashboard` | Recipient JWT | Files shared with recipient & personal logs |
| `GET` | `/api/files` | Owner JWT | List owner's encrypted files |
| `POST` | `/api/files/upload` | Owner JWT | Store AES-256-GCM encrypted blob |
| `GET` | `/api/files/:id/download` | Owner JWT | Owner encrypted download |
| `DELETE` | `/api/files/:id` | Owner JWT | Delete file & revoke share links |
| `POST` | `/api/files/:id/share` | Owner JWT | Create expiring/limited/recipient-targeted link |
| `GET` | `/api/shares` | Owner JWT | List owner's share links |
| `POST` | `/api/shares/:id/revoke` | Owner JWT | Instantly revoke share link |
| `GET` | `/api/s/:token` | Public | Share link metadata check |
| `POST` | `/api/s/:token/download` | Public/JWT | Policy-enforced download & audit logging |
| `GET` | `/api/logs` | JWT | User's audit log history |
| `POST` | `/api/contact` | Public | Submit contact form inquiry |
