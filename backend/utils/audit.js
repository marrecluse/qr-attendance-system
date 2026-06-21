// =============================================================
// utils/audit.js — Security audit event logger
// =============================================================
'use strict';

const { pool } = require('../db');

/**
 * logAudit
 * Writes a security event to the audit_log table.
 * Fails silently — a logging failure should never break the main flow.
 *
 * @param {string}  eventType  - e.g. 'REPLAY_ATTEMPT', 'INVALID_TOKEN', 'PROXY_DETECTED'
 * @param {number}  sessionId  - session_id (nullable)
 * @param {number}  userId     - user_id (nullable)
 * @param {string}  jti        - JWT unique ID (nullable)
 * @param {string}  ip         - Client IP address
 * @param {string}  detail     - Human-readable detail string
 */
async function logAudit(eventType, sessionId, userId, jti, ip, detail = '') {
  try {
    await pool.query(
      `INSERT INTO audit_log
         (event_type, session_id, user_id, jti, ip_address, detail)
       VALUES ($1, $2, $3, $4, $5::inet, $6)`,
      [
        eventType,
        sessionId || null,
        userId    || null,
        jti       || null,
        ip        || null,
        detail.slice(0, 1000),  // truncate to avoid huge payloads
      ]
    );
  } catch (err) {
    // Log to console but do not propagate — audit failure must not affect check-in
    console.error('[AUDIT LOG ERROR]', err.message);
  }
}

/**
 * Predefined event type constants — use these instead of raw strings
 * to avoid typos and make grep-searching easier.
 */
const AuditEvent = {
  REPLAY_ATTEMPT    : 'REPLAY_ATTEMPT',
  INVALID_TOKEN     : 'INVALID_TOKEN',
  EXPIRED_TOKEN     : 'EXPIRED_TOKEN',
  PROXY_DETECTED    : 'PROXY_DETECTED',
  DUPLICATE_CHECKIN : 'DUPLICATE_CHECKIN',
  SESSION_CLOSED    : 'SESSION_CLOSED',
  WRONG_PIN         : 'WRONG_PIN',
  OFF_CAMPUS_CHECKIN: 'OFF_CAMPUS_CHECKIN',
};

module.exports = { logAudit, AuditEvent };
