/**
 * SecureShare Complete Backend Server
 * Stack: Node.js + Express.js + MongoDB + Mongoose + JWT + bcrypt + Multer + Node.js Crypto (AES-256-GCM)
 *
 * Run with:
 *   cd server && npm install && npm start
 */
require('dotenv').config();
const cors = require('cors');
const express = require('express');
const fs = require('fs');
const mongoose = require('mongoose');
const path = require('path');

const authRoutes = require('./routes/authRoutes');
const uploadRoutes = require('./routes/uploadRoutes');
const shareRoutes = require('./routes/shareRoutes');
const activityRoutes = require('./routes/activityRoutes');
const dashboardRoutes = require('./routes/dashboardRoutes');
const { getEncryptionKey } = require('./utils/encryption');

const app = express();
const PORT = Number(process.env.PORT || 5000);
const MONGO_URI = process.env.MONGO_URI || '';
const FRONTEND_DIST = path.join(__dirname, '..', 'frontend', 'dist');

const allowedOrigins = new Set(
  [
    'http://localhost',
    'http://localhost:5173',
    'http://127.0.0.1:5173',
    'http://localhost:4173',
    process.env.CORS_ORIGIN,
  ].filter(Boolean)
);

app.use(
  cors({
    origin(origin, cb) {
      if (!origin || allowedOrigins.has(origin)) return cb(null, true);
      return cb(new Error('Origin not allowed by CORS policy.'));
    },
    credentials: true,
  })
);

app.use((_req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  next();
});

app.use(express.json({ limit: '2mb' }));

// Health Check
app.get('/api/health', (_req, res) => {
  const ready = mongoose.connection.readyState === 1;
  res.json({
    status: ready ? 'ok' : 'degraded',
    service: 'SecureShare Backend (Node.js + Express + MongoDB + Mongoose)',
    database: ready ? 'MongoDB (connected)' : 'MongoDB (disconnected)',
    auth: 'JWT (HS256) + bcrypt',
    encryption: 'AES-256-GCM',
    serverTime: new Date().toISOString(),
  });
});

// Mount API Modules
app.use('/api/auth', authRoutes);
app.use('/api/files', uploadRoutes);
app.use('/api', shareRoutes);
app.use('/api', activityRoutes);
app.use('/api', dashboardRoutes);

// 404 handler for unknown API routes
app.use('/api', (_req, res) => {
  res.status(404).json({ error: 'API endpoint not found.', code: 'not_found' });
});

// Serve built React frontend in production if present
if (fs.existsSync(FRONTEND_DIST)) {
  app.use(express.static(FRONTEND_DIST));
  app.get('*', (_req, res) => {
    res.sendFile(path.join(FRONTEND_DIST, 'index.html'));
  });
}

// Centralized error handler (never leaks stack traces in production)
app.use((err, _req, res, _next) => {
  console.error('[SecureShare Server Error]', err.message);
  const statusCode = err.statusCode || (err.name === 'ValidationError' ? 400 : 500);
  res.status(statusCode).json({
    error:
      process.env.NODE_ENV === 'production' && statusCode === 500
        ? 'An unexpected server error occurred.'
        : err.message || 'Internal server error.',
    code: err.code || 'server_error',
  });
});

async function start() {
  if (!MONGO_URI) {
    throw new Error('MONGO_URI is required. Set it in server/.env (see server/.env.example).');
  }
  if (!process.env.JWT_SECRET) {
    throw new Error('JWT_SECRET is required. Set it in server/.env (see server/.env.example).');
  }
  getEncryptionKey(); // Validate 64-hex-char ENCRYPTION_KEY

  await mongoose.connect(MONGO_URI, { serverSelectionTimeoutMS: 5000 });
  console.log('[SecureShare] Connected to MongoDB.');
  app.listen(PORT, '127.0.0.1', () => {
    console.log(`[SecureShare] API server listening on http://127.0.0.1:${PORT}`);
  });
}

if (require.main === module) {
  start().catch((err) => {
    console.error('[SecureShare] Startup failed:', err.message);
    process.exit(1);
  });
}

module.exports = app;
