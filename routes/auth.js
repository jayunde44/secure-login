// routes/auth.js
const express = require('express');
const router = express.Router();
const bcrypt = require('bcrypt');
const speakeasy = require('speakeasy');
const QRCode = require('qrcode');
const { body, validationResult } = require('express-validator');
const db = require('../db/connection');
const { requireAuth } = require('../middleware/auth');

const SALT_ROUNDS = 12;

// ─── REGISTER ────────────────────────────────────────────────────────────────
router.post('/register', [
  body('username')
    .trim()
    .isLength({ min: 3, max: 50 }).withMessage('Username must be 3–50 characters')
    .matches(/^[a-zA-Z0-9_]+$/).withMessage('Username can only contain letters, numbers, underscores'),
  body('email')
    .trim()
    .isEmail().withMessage('Invalid email address')
    .normalizeEmail(),
  body('password')
    .isLength({ min: 8 }).withMessage('Password must be at least 8 characters')
    .matches(/[A-Z]/).withMessage('Password must contain at least one uppercase letter')
    .matches(/[0-9]/).withMessage('Password must contain at least one number')
], async (req, res) => {
  try {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
      return res.status(400).json({ errors: errors.array() });
    }

    const { username, email, password } = req.body;

    // Check if user already exists
    const [existing] = await db.query(
      'SELECT id FROM users WHERE email = ? OR username = ?',
      [email, username]
    );
    if (existing.length > 0) {
      return res.status(409).json({ error: 'Username or email already taken.' });
    }

    // Hash password
    const passwordHash = await bcrypt.hash(password, SALT_ROUNDS);

    // Insert user
    const [result] = await db.query(
      'INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)',
      [username, email, passwordHash]
    );

    return res.status(201).json({ message: 'Registration successful. Please log in.' });
  } catch (err) {
    console.error('Register error:', err);
    return res.status(500).json({ error: 'Internal server error.' });
  }
});

// ─── LOGIN ────────────────────────────────────────────────────────────────────
router.post('/login', [
  body('email').trim().isEmail().normalizeEmail(),
  body('password').notEmpty()
], async (req, res) => {
  try {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
      return res.status(400).json({ errors: errors.array() });
    }

    const { email, password } = req.body;

    const [rows] = await db.query(
      'SELECT id, username, password_hash, totp_enabled FROM users WHERE email = ?',
      [email]
    );

    if (rows.length === 0) {
      // Same message for missing user and wrong password — prevents user enumeration
      return res.status(401).json({ error: 'Invalid email or password.' });
    }

    const user = rows[0];
    const passwordMatch = await bcrypt.compare(password, user.password_hash);
    if (!passwordMatch) {
      return res.status(401).json({ error: 'Invalid email or password.' });
    }

    if (user.totp_enabled) {
      // Store partial session — user must verify 2FA before full access
      req.session.pendingUserId = user.id;
      req.session.pendingUsername = user.username;
      return res.status(200).json({ requires2FA: true });
    }

    // Full login
    req.session.userId = user.id;
    req.session.username = user.username;
    return res.status(200).json({ message: 'Login successful.', username: user.username });
  } catch (err) {
    console.error('Login error:', err);
    return res.status(500).json({ error: 'Internal server error.' });
  }
});

// ─── VERIFY 2FA TOKEN ─────────────────────────────────────────────────────────
router.post('/verify-2fa', async (req, res) => {
  try {
    if (!req.session.pendingUserId) {
      return res.status(400).json({ error: 'No pending 2FA session.' });
    }

    const { token } = req.body;
    if (!token) return res.status(400).json({ error: 'Token required.' });

    const [rows] = await db.query(
      'SELECT totp_secret FROM users WHERE id = ?',
      [req.session.pendingUserId]
    );

    if (rows.length === 0) return res.status(400).json({ error: 'User not found.' });

    const verified = speakeasy.totp.verify({
      secret: rows[0].totp_secret,
      encoding: 'base32',
      token,
      window: 1 // Allow 30s clock drift
    });

    if (!verified) return res.status(401).json({ error: 'Invalid or expired token.' });

    // Promote to full session
    req.session.userId = req.session.pendingUserId;
    req.session.username = req.session.pendingUsername;
    delete req.session.pendingUserId;
    delete req.session.pendingUsername;

    return res.status(200).json({ message: 'Login successful.', username: req.session.username });
  } catch (err) {
    console.error('2FA verify error:', err);
    return res.status(500).json({ error: 'Internal server error.' });
  }
});

// ─── SETUP 2FA (generate QR code) ─────────────────────────────────────────────
router.post('/setup-2fa', requireAuth, async (req, res) => {
  try {
    const secret = speakeasy.generateSecret({
      name: `SecureLogin (${req.session.username})`
    });

    // Save secret temporarily (not enabled yet until confirmed)
    await db.query(
      'UPDATE users SET totp_secret = ? WHERE id = ?',
      [secret.base32, req.session.userId]
    );

    const qrCodeUrl = await QRCode.toDataURL(secret.otpauth_url);

    return res.status(200).json({
      secret: secret.base32,
      qrCode: qrCodeUrl
    });
  } catch (err) {
    console.error('2FA setup error:', err);
    return res.status(500).json({ error: 'Internal server error.' });
  }
});

// ─── CONFIRM 2FA ENABLE ───────────────────────────────────────────────────────
router.post('/confirm-2fa', requireAuth, async (req, res) => {
  try {
    const { token } = req.body;
    if (!token) return res.status(400).json({ error: 'Token required.' });

    const [rows] = await db.query(
      'SELECT totp_secret FROM users WHERE id = ?',
      [req.session.userId]
    );

    const verified = speakeasy.totp.verify({
      secret: rows[0].totp_secret,
      encoding: 'base32',
      token,
      window: 1
    });

    if (!verified) return res.status(401).json({ error: 'Invalid token. 2FA not enabled.' });

    await db.query(
      'UPDATE users SET totp_enabled = TRUE WHERE id = ?',
      [req.session.userId]
    );

    return res.status(200).json({ message: '2FA enabled successfully.' });
  } catch (err) {
    console.error('2FA confirm error:', err);
    return res.status(500).json({ error: 'Internal server error.' });
  }
});

// ─── LOGOUT ───────────────────────────────────────────────────────────────────
router.post('/logout', (req, res) => {
  req.session.destroy(err => {
    if (err) return res.status(500).json({ error: 'Logout failed.' });
    res.clearCookie('connect.sid');
    return res.status(200).json({ message: 'Logged out.' });
  });
});

// ─── SESSION CHECK ────────────────────────────────────────────────────────────
router.get('/me', requireAuth, async (req, res) => {
  return res.status(200).json({
    userId: req.session.userId,
    username: req.session.username
  });
});

module.exports = router;
