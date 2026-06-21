// =============================================================
// routes/attendance.js — QR generation + check-in validation
// Core security module: rotating token + 7-step pipeline
// =============================================================
'use strict';

const express = require('express');
const jwt     = require('jsonwebtoken');
const { v4: uuidv4 } = require('uuid');
const { Parser } = require('json2csv');

const { pool }          = require('../db');
const { authenticateJWT, requireRole } = require('../middleware/auth');
const { logAudit }      = require('../utils/audit');

const router = express.Router();

const TOKEN_EXPIRY_SECONDS = parseInt(process.env.QR_TOKEN_EXPIRY_SECONDS) || 20;
const CLOCK_SKEW_SECONDS   = parseInt(process.env.CLOCK_SKEW_SECONDS)      || 2;
const QR_SECRET            = process.env.QR_SECRET;

if (!QR_SECRET) {
  throw new Error('QR_SECRET environment variable is not set');
}

// =============================================================
// GET /api/sessions/:id/qr
// Generate a new rotating QR token for a lecturer's open session
// =============================================================
router.get('/:id/qr', authenticateJWT, requireRole('lecturer', 'admin'), async (req, res, next) => {
  const sessionId = parseInt(req.params.id, 10);

  try {
    // 1. Verify session exists and is open
    const { rows } = await pool.query(
      `SELECT session_id, status, session_pin
       FROM sessions
       WHERE session_id = $1`,
      [sessionId]
    );

    if (!rows.length)        return res.status(404).json({ error: 'Session not found' });
    if (rows[0].status !== 'open')
                             return res.status(400).json({ error: 'Session is closed' });

    // 2. Generate cryptographically unique jti
    const jti = uuidv4();

    // 3. Build and sign JWT payload
    const iat = Math.floor(Date.now() / 1000);
    const payload = { sessionId, jti, iat };

    const token = jwt.sign(payload, QR_SECRET, {
      algorithm : 'HS256',
      expiresIn : TOKEN_EXPIRY_SECONDS,   // injects exp = iat + 20
    });

    res.json({
      token,
      expiresIn  : TOKEN_EXPIRY_SECONDS,
      pinEnabled : !!rows[0].session_pin,
    });

  } catch (err) {
    next(err);
  }
});

// =============================================================
// POST /api/attendance/checkin
// 7-Step token validation pipeline
// =============================================================
router.post('/checkin', authenticateJWT, requireRole('student'), async (req, res, next) => {
  const { token, pin } = req.body;
  const studentId      = req.user.userId;
  const clientIp       = req.ip;

  if (!token) return res.status(400).json({ error: 'QR token is required' });

  // ── STEP 1: Signature verification ───────────────────────────
  let payload;
  try {
    payload = jwt.verify(token, QR_SECRET, {
      algorithms   : ['HS256'],
      clockTolerance: CLOCK_SKEW_SECONDS,  // ±2s for device clock drift
    });
  } catch (err) {
    const msg = err.name === 'TokenExpiredError'
      ? 'QR code has expired — please scan the latest code'
      : 'Invalid QR code';
    await logAudit('INVALID_TOKEN', null, studentId, null, clientIp, err.message);
    return res.status(401).json({ error: msg });
  }

  const { sessionId, jti } = payload;
  const client = await pool.connect();

  try {
    await client.query('BEGIN');

    // ── STEP 2: Expiry already enforced by jwt.verify (via exp + clockTolerance)

    // ── STEP 3: Session open check ────────────────────────────
    const sessionRes = await client.query(
      `SELECT session_id, status, session_pin, late_threshold
       FROM sessions WHERE session_id = $1`,
      [sessionId]
    );
    if (!sessionRes.rows.length || sessionRes.rows[0].status !== 'open') {
      await client.query('ROLLBACK');
      return res.status(404).json({ error: 'Session not found or already closed' });
    }
    const session = sessionRes.rows[0];

    // ── STEP 3b: Session PIN check (optional layer) ───────────
    if (session.session_pin) {
      if (!pin || pin.toString() !== session.session_pin.toString()) {
        await client.query('ROLLBACK');
        return res.status(403).json({ error: 'Incorrect session PIN' });
      }
    }

    // ── STEP 4: Replay prevention — jti blacklist ─────────────
    // INSERT ... ON CONFLICT DO NOTHING handles concurrent race conditions atomically
    const insertToken = await client.query(
      `INSERT INTO used_tokens (jti, session_id, expires_at)
       VALUES ($1, $2, to_timestamp($3))
       ON CONFLICT (jti) DO NOTHING
       RETURNING jti`,
      [jti, sessionId, payload.exp]
    );

    if (insertToken.rowCount === 0) {
      // jti already existed → replay attempt
      await client.query('ROLLBACK');
      await logAudit('REPLAY_ATTEMPT', sessionId, studentId, jti, clientIp, 'jti already in blacklist');
      return res.status(409).json({ error: 'QR code has already been used' });
    }

    // ── STEP 5: Duplicate student check ───────────────────────
    const dupCheck = await client.query(
      `SELECT record_id FROM attendance_records
       WHERE session_id = $1 AND user_id = $2`,
      [sessionId, studentId]
    );
    if (dupCheck.rows.length) {
      await client.query('ROLLBACK');
      return res.status(409).json({ error: 'You have already checked in for this session' });
    }

    // ── STEP 6: Determine late status ─────────────────────────
    const isLate = session.late_threshold
      ? new Date() > new Date(session.late_threshold)
      : false;

    // ── STEP 7: Detect network flag (off-campus IP) ───────────
    const onCampus = isOnCampusIp(clientIp);

    // ── STEP 7b: Record attendance ────────────────────────────
    await client.query(
      `INSERT INTO attendance_records
         (session_id, user_id, is_late, network_flag)
       VALUES ($1, $2, $3, $4)`,
      [sessionId, studentId, isLate, !onCampus]
    );

    await client.query('COMMIT');

    return res.status(200).json({
      success : true,
      message : isLate ? 'Attendance recorded — marked as late' : 'Attendance recorded',
      isLate,
    });

  } catch (err) {
    await client.query('ROLLBACK');
    next(err);
  } finally {
    client.release();
  }
});

// =============================================================
// GET /api/sessions/:id/report  — Full attendance list for a session
// =============================================================
router.get('/:id/report', authenticateJWT, requireRole('lecturer', 'admin'), async (req, res, next) => {
  const sessionId = parseInt(req.params.id, 10);
  try {
    const { rows } = await pool.query(
      `SELECT
          u.user_id,
          u.full_name,
          u.email,
          u.banner_id,
          ar.check_in_time AT TIME ZONE 'UTC' AS check_in_time,
          ar.is_late,
          ar.network_flag
       FROM attendance_records ar
       JOIN users u ON ar.user_id = u.user_id
       WHERE ar.session_id = $1
       ORDER BY ar.check_in_time`,
      [sessionId]
    );
    res.json({ sessionId, count: rows.length, records: rows });
  } catch (err) {
    next(err);
  }
});

// =============================================================
// GET /api/sessions/:id/export  — CSV download
// =============================================================
router.get('/:id/export', authenticateJWT, requireRole('lecturer', 'admin'), async (req, res, next) => {
  const sessionId = parseInt(req.params.id, 10);
  try {
    const { rows } = await pool.query(
      `SELECT
          u.full_name    AS "Student Name",
          u.email        AS "Email",
          u.banner_id    AS "Banner ID",
          s.module_code  AS "Module",
          s.start_time::date AS "Session Date",
          ar.check_in_time AT TIME ZONE 'UTC' AS "Check-in Time (UTC)",
          CASE WHEN ar.is_late    THEN 'Yes' ELSE 'No' END AS "Late",
          CASE WHEN ar.network_flag THEN 'Off-campus' ELSE 'On-campus' END AS "Network"
       FROM attendance_records ar
       JOIN users u    ON ar.user_id    = u.user_id
       JOIN sessions s ON ar.session_id = s.session_id
       WHERE ar.session_id = $1
       ORDER BY ar.check_in_time`,
      [sessionId]
    );

    const fields = ['Student Name', 'Email', 'Banner ID', 'Module',
                    'Session Date', 'Check-in Time (UTC)', 'Late', 'Network'];
    const parser = new Parser({ fields });
    const csv    = parser.parse(rows);

    res.header('Content-Type', 'text/csv');
    res.attachment(`attendance_session_${sessionId}_${new Date().toISOString().slice(0,10)}.csv`);
    res.send(csv);

  } catch (err) {
    next(err);
  }
});

// =============================================================
// Helper: basic campus IP check (configure CAMPUS_CIDR in .env)
// =============================================================
function isOnCampusIp(ip) {
  const campusCidrs = (process.env.CAMPUS_CIDR || '').split(',').filter(Boolean);
  if (!campusCidrs.length) return true;  // not configured → assume on-campus
  // Simplified prefix check; use a proper CIDR library (e.g. cidr-tools) in production
  return campusCidrs.some(cidr => ip.startsWith(cidr.split('/')[0].slice(0, -2)));
}

module.exports = router;
