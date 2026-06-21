// =============================================================
// routes/auth.js — Authentication endpoints
// =============================================================
'use strict';

const express = require('express');
const bcrypt  = require('bcrypt');
const jwt     = require('jsonwebtoken');
const { pool } = require('../db');
const { authenticateJWT, requireRole } = require('../middleware/auth');

const router = express.Router();
const SALT_ROUNDS    = 12;
const SESSION_SECRET = process.env.SESSION_SECRET;
const SESSION_EXPIRY = process.env.SESSION_EXPIRY || '8h';

if (!SESSION_SECRET) throw new Error('SESSION_SECRET environment variable is not set');

// =============================================================
// POST /api/auth/login
// =============================================================
router.post('/login', async (req, res, next) => {
  const { email, password } = req.body;
  if (!email || !password)
    return res.status(400).json({ error: 'Email and password are required' });

  try {
    const { rows } = await pool.query(
      'SELECT user_id, email, password_hash, role, full_name FROM users WHERE email = $1',
      [email.toLowerCase().trim()]
    );

    if (!rows.length)
      return res.status(401).json({ error: 'Invalid email or password' });

    const user = rows[0];
    const valid = await bcrypt.compare(password, user.password_hash);
    if (!valid)
      return res.status(401).json({ error: 'Invalid email or password' });

    const token = jwt.sign(
      { userId: user.user_id, role: user.role, email: user.email },
      SESSION_SECRET,
      { algorithm: 'HS256', expiresIn: SESSION_EXPIRY }
    );

    res.json({
      token,
      expiresIn: SESSION_EXPIRY,
      user: { userId: user.user_id, fullName: user.full_name, role: user.role },
    });

  } catch (err) {
    next(err);
  }
});

// =============================================================
// POST /api/auth/register  (admin only)
// =============================================================
router.post('/register', authenticateJWT, requireRole('admin'), async (req, res, next) => {
  const { email, password, fullName, role = 'student', bannerId } = req.body;
  if (!email || !password || !fullName)
    return res.status(400).json({ error: 'email, password and fullName are required' });

  try {
    const hash = await bcrypt.hash(password, SALT_ROUNDS);
    const { rows } = await pool.query(
      `INSERT INTO users (email, password_hash, full_name, role, banner_id)
       VALUES ($1, $2, $3, $4, $5)
       RETURNING user_id, email, full_name, role`,
      [email.toLowerCase().trim(), hash, fullName, role, bannerId || null]
    );
    res.status(201).json({ user: rows[0] });
  } catch (err) {
    if (err.code === '23505') // unique violation
      return res.status(409).json({ error: 'A user with this email already exists' });
    next(err);
  }
});

// =============================================================
// GET /api/auth/me  — Returns current authenticated user info
// =============================================================
router.get('/me', authenticateJWT, async (req, res, next) => {
  try {
    const { rows } = await pool.query(
      'SELECT user_id, email, full_name, role, banner_id, created_at FROM users WHERE user_id = $1',
      [req.user.userId]
    );
    if (!rows.length) return res.status(404).json({ error: 'User not found' });
    res.json({ user: rows[0] });
  } catch (err) {
    next(err);
  }
});

module.exports = router;
