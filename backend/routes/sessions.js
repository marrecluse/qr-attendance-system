// =============================================================
// routes/sessions.js — Session lifecycle management
// =============================================================
'use strict';

const express = require('express');
const crypto  = require('crypto');
const { pool } = require('../db');
const { authenticateJWT, requireRole } = require('../middleware/auth');

const router = express.Router();

// GET /api/sessions — List sessions for the authenticated lecturer
router.get('/', authenticateJWT, requireRole('lecturer', 'admin'), async (req, res, next) => {
  try {
    const { rows } = await pool.query(
      `SELECT
          s.*,
          ss.total_checked_in,
          ss.total_late,
          ss.attendance_pct
       FROM sessions s
       LEFT JOIN session_summary ss USING (session_id)
       WHERE s.lecturer_id = $1
       ORDER BY s.start_time DESC
       LIMIT 50`,
      [req.user.userId]
    );
    res.json({ sessions: rows });
  } catch (err) {
    next(err);
  }
});

// POST /api/sessions — Create a new attendance session
router.post('/', authenticateJWT, requireRole('lecturer', 'admin'), async (req, res, next) => {
  const {
    moduleCode,
    moduleName,
    room,
    lateThresholdMinutes,
    enablePin = false,
  } = req.body;

  if (!moduleCode) return res.status(400).json({ error: 'moduleCode is required' });

  try {
    const pin = enablePin
      ? crypto.randomInt(100000, 999999).toString()
      : null;

    // Build the late_threshold expression safely
    const lateMinutes = parseInt(lateThresholdMinutes, 10);
    const lateExpr = (!isNaN(lateMinutes) && lateMinutes > 0)
      ? `NOW() + INTERVAL '${lateMinutes} minutes'`
      : 'NULL';

    const { rows } = await pool.query(
      `INSERT INTO sessions
         (module_code, module_name, lecturer_id, room, session_pin, late_threshold)
       VALUES ($1, $2, $3, $4, $5, ${lateExpr})
       RETURNING *`,
      [moduleCode.toUpperCase(), moduleName || null, req.user.userId, room || null, pin]
    );

    // Return pin only once — on creation
    res.status(201).json({ session: rows[0], pin });

  } catch (err) {
    next(err);
  }
});

// PATCH /api/sessions/:id/close — Close an open session
router.patch('/:id/close', authenticateJWT, requireRole('lecturer', 'admin'), async (req, res, next) => {
  const sessionId = parseInt(req.params.id, 10);
  try {
    const { rows } = await pool.query(
      `UPDATE sessions
       SET status = 'closed', end_time = NOW()
       WHERE session_id = $1
         AND lecturer_id = $2
         AND status = 'open'
       RETURNING *`,
      [sessionId, req.user.userId]
    );
    if (!rows.length) {
      return res.status(404).json({ error: 'Session not found or already closed' });
    }
    res.json({ session: rows[0] });
  } catch (err) {
    next(err);
  }
});

// GET /api/sessions/:id/report — Attendance records for a session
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

// GET /api/sessions/:id/export — CSV download for a session
router.get('/:id/export', authenticateJWT, requireRole('lecturer', 'admin'), async (req, res, next) => {
  const sessionId = parseInt(req.params.id, 10);
  try {
    const { rows } = await pool.query(
      `SELECT
          u.full_name                                          AS "Student Name",
          u.email                                             AS "Email",
          u.banner_id                                         AS "Banner ID",
          s.module_code                                       AS "Module",
          s.start_time::date                                  AS "Session Date",
          ar.check_in_time AT TIME ZONE 'UTC'                 AS "Check-in Time (UTC)",
          CASE WHEN ar.is_late      THEN 'Yes' ELSE 'No' END  AS "Late",
          CASE WHEN ar.network_flag THEN 'Off-campus' ELSE 'On-campus' END AS "Network"
       FROM attendance_records ar
       JOIN users u    ON ar.user_id    = u.user_id
       JOIN sessions s ON ar.session_id = s.session_id
       WHERE ar.session_id = $1
       ORDER BY ar.check_in_time`,
      [sessionId]
    );

    const { buildCSV } = require('../utils/csvExport');
    const fields = ['Student Name', 'Email', 'Banner ID', 'Module',
                    'Session Date', 'Check-in Time (UTC)', 'Late', 'Network'];
    const csv = buildCSV(rows, fields);

    res.header('Content-Type', 'text/csv; charset=utf-8');
    res.attachment(`attendance_session_${sessionId}_${new Date().toISOString().slice(0, 10)}.csv`);
    res.send(csv);
  } catch (err) {
    next(err);
  }
});

module.exports = router;
