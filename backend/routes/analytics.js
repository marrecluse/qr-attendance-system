// =============================================================
// routes/analytics.js — Attendance analytics endpoints
// =============================================================
'use strict';

const express = require('express');
const { pool } = require('../db');
const { authenticateJWT, requireRole } = require('../middleware/auth');

const router = express.Router();

// GET /api/analytics/module/:code
// Session-by-session attendance rates for a module (last 20 sessions)
router.get('/module/:code', authenticateJWT, requireRole('lecturer', 'admin'), async (req, res, next) => {
  const moduleCode = req.params.code.toUpperCase();
  try {
    const { rows } = await pool.query(
      `SELECT
          session_id,
          start_time,
          total_checked_in,
          total_late,
          ROUND(CAST(attendance_pct AS numeric), 1) AS attendance_pct
       FROM session_summary
       WHERE module_code = $1
       ORDER BY start_time DESC
       LIMIT 20`,
      [moduleCode]
    );
    res.json({ moduleCode, sessions: rows });
  } catch (err) {
    next(err);
  }
});

// GET /api/analytics/student/:id
// Individual student attendance summary across modules
router.get('/student/:id', authenticateJWT, async (req, res, next) => {
  const userId = parseInt(req.params.id, 10);

  // Students may only view their own data
  if (req.user.role === 'student' && req.user.userId !== userId) {
    return res.status(403).json({ error: 'Forbidden — you can only view your own attendance' });
  }

  try {
    const { rows } = await pool.query(
      `SELECT * FROM student_attendance_summary WHERE user_id = $1`,
      [userId]
    );
    res.json({ userId, records: rows });
  } catch (err) {
    next(err);
  }
});

// GET /api/analytics/module/:code/export
// Export full module attendance as CSV
router.get('/module/:code/export', authenticateJWT, requireRole('lecturer', 'admin'), async (req, res, next) => {
  const moduleCode = req.params.code.toUpperCase();
  try {
    const { rows } = await pool.query(
      `SELECT
          u.full_name                                        AS "Student Name",
          u.email                                            AS "Email",
          u.banner_id                                        AS "Banner ID",
          s.module_code                                      AS "Module",
          s.start_time::date                                 AS "Session Date",
          ar.check_in_time AT TIME ZONE 'UTC'                AS "Check-in Time (UTC)",
          CASE WHEN ar.is_late       THEN 'Yes' ELSE 'No' END AS "Late",
          CASE WHEN ar.network_flag  THEN 'Off-campus' ELSE 'On-campus' END AS "Network"
       FROM attendance_records ar
       JOIN users u    ON ar.user_id    = u.user_id
       JOIN sessions s ON ar.session_id = s.session_id
       WHERE s.module_code = $1
       ORDER BY s.start_time DESC, u.full_name`,
      [moduleCode]
    );

    const { buildCSV } = require('../utils/csvExport');
    const fields = ['Student Name', 'Email', 'Banner ID', 'Module',
                    'Session Date', 'Check-in Time (UTC)', 'Late', 'Network'];
    const csv = buildCSV(rows, fields);

    res.header('Content-Type', 'text/csv; charset=utf-8');
    res.attachment(`attendance_${moduleCode}_${new Date().toISOString().slice(0, 10)}.csv`);
    res.send(csv);
  } catch (err) {
    next(err);
  }
});

module.exports = router;
