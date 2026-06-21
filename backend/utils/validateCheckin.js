// =============================================================
// utils/validateCheckin.js
// Extracted 7-step validation pipeline — testable in isolation
// Called by routes/attendance.js AND unit tests
// =============================================================
'use strict';

const jwt = require('jsonwebtoken');

const CLOCK_SKEW = parseInt(process.env.CLOCK_SKEW_SECONDS) || 2;

/**
 * validateCheckin
 * Runs steps 1-7 of the token validation pipeline.
 * Returns { success, statusCode, error, data }
 *
 * @param {string}  token      - JWT string from QR scan
 * @param {string}  secret     - QR_SECRET used to verify signature
 * @param {number}  studentId  - Authenticated student's user_id
 * @param {string}  clientIp   - Request IP address
 * @param {object}  dbClient   - Active pg client (inside a transaction)
 * @param {string}  [pin]      - Optional session PIN submitted by student
 */
async function validateCheckin(token, secret, studentId, clientIp, dbClient, pin) {
  // ── STEP 1: Signature verification ─────────────────────────
  let payload;
  try {
    payload = jwt.verify(token, secret, {
      algorithms    : ['HS256'],
      clockTolerance: CLOCK_SKEW,
    });
  } catch (err) {
    const expired = err.name === 'TokenExpiredError';
    return {
      success    : false,
      statusCode : 401,
      error      : expired
        ? 'QR code has expired — please scan the latest code'
        : 'Invalid QR code — signature verification failed',
    };
  }

  const { sessionId, jti } = payload;

  // ── STEP 2: Expiry enforced by jwt.verify above (via exp + clockTolerance)

  // ── STEP 3: Session open check ──────────────────────────────
  const sessionRes = await dbClient.query(
    `SELECT session_id, status, session_pin, late_threshold
     FROM sessions WHERE session_id = $1`,
    [sessionId]
  );

  if (!sessionRes.rows.length || sessionRes.rows[0].status !== 'open') {
    return { success: false, statusCode: 404, error: 'Session not found or already closed' };
  }

  const session = sessionRes.rows[0];

  // ── STEP 3b: Session PIN (optional) ────────────────────────
  if (session.session_pin) {
    if (!pin || String(pin) !== String(session.session_pin)) {
      return { success: false, statusCode: 403, error: 'Incorrect or missing session PIN' };
    }
  }

  // ── STEP 4: Replay prevention — jti blacklist ───────────────
  // INSERT ... ON CONFLICT DO NOTHING is atomic; prevents race conditions
  const tokenInsert = await dbClient.query(
    `INSERT INTO used_tokens (jti, session_id, expires_at)
     VALUES ($1, $2, to_timestamp($3))
     ON CONFLICT (jti) DO NOTHING
     RETURNING jti`,
    [jti, sessionId, payload.exp]
  );

  if (tokenInsert.rowCount === 0) {
    return {
      success    : false,
      statusCode : 409,
      error      : 'This QR code has already been used — please wait for the next code',
    };
  }

  // ── STEP 5: Duplicate student check ────────────────────────
  const dupRes = await dbClient.query(
    `SELECT record_id FROM attendance_records
     WHERE session_id = $1 AND user_id = $2`,
    [sessionId, studentId]
  );

  if (dupRes.rows.length) {
    return {
      success    : false,
      statusCode : 409,
      error      : 'You have already checked in for this session',
    };
  }

  // ── STEP 6: Determine late status ──────────────────────────
  const isLate = session.late_threshold
    ? new Date() > new Date(session.late_threshold)
    : false;

  // ── STEP 7: Network flag (off-campus IP detection) ─────────
  const onCampus = isOnCampusIp(clientIp);

  return {
    success   : true,
    statusCode: 200,
    data      : { sessionId, isLate, networkFlag: !onCampus },
  };
}

// ── Helpers ────────────────────────────────────────────────────
function isOnCampusIp(ip) {
  const cidrs = (process.env.CAMPUS_CIDR || '').split(',').filter(Boolean);
  if (!cidrs.length) return true;
  return cidrs.some(cidr => ip.startsWith(cidr.split('/')[0].slice(0, -2)));
}

module.exports = { validateCheckin };
