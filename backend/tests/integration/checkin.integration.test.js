// =============================================================
// tests/integration/checkin.integration.test.js
// End-to-end API flow tests using Supertest + test database
//
// Pre-requisites:
//   export TEST_DATABASE_URL=postgresql://user:pass@localhost/qr_test
//   npm run db:init  (run schema.sql against test DB first)
//   npm test
// =============================================================
'use strict';

const request = require('supertest');
const jwt     = require('jsonwebtoken');
const { v4: uuidv4 } = require('uuid');

// Override DB URL to test database before loading app
process.env.DATABASE_URL = process.env.TEST_DATABASE_URL
  || 'postgresql://postgres:postgres@localhost:5432/qr_attendance_test';
process.env.SESSION_SECRET = 'integration-test-session-secret-32chars!!';
process.env.QR_SECRET      = 'integration-test-qr-secret-32chars!!!!!';
process.env.NODE_ENV       = 'test';

const app  = require('../../backend/app');
const { pool } = require('../../backend/db');

// ── Helper: make a QR token directly (bypasses the HTTP endpoint) ──
function makeQRToken(sessionId, expiresIn = '20s') {
  const jti = uuidv4();
  const token = jwt.sign(
    { sessionId, jti },
    process.env.QR_SECRET,
    { algorithm: 'HS256', expiresIn }
  );
  return { token, jti };
}

// ── Helper: make a session JWT for a user ─────────────────────
function makeSessionToken(userId, role = 'student') {
  return jwt.sign(
    { userId, role, email: `user${userId}@test.ac.uk` },
    process.env.SESSION_SECRET,
    { algorithm: 'HS256', expiresIn: '1h' }
  );
}

// =============================================================
// Setup / Teardown
// =============================================================
let testStudentId;
let testLecturerId;
let testSessionId;

beforeAll(async () => {
  // Clear test data
  await pool.query('DELETE FROM audit_log');
  await pool.query('DELETE FROM used_tokens');
  await pool.query('DELETE FROM attendance_records');
  await pool.query('DELETE FROM sessions');
  await pool.query("DELETE FROM users WHERE email LIKE '%@test.ac.uk'");

  // Create test lecturer
  const lRes = await pool.query(
    `INSERT INTO users (email, password_hash, role, full_name, banner_id)
     VALUES ('lecturer@test.ac.uk', '$2b$12$fakehash', 'lecturer', 'Test Lecturer', 'LECT001')
     RETURNING user_id`
  );
  testLecturerId = lRes.rows[0].user_id;

  // Create test student
  const sRes = await pool.query(
    `INSERT INTO users (email, password_hash, role, full_name, banner_id)
     VALUES ('student@test.ac.uk', '$2b$12$fakehash', 'student', 'Test Student', 'STU001')
     RETURNING user_id`
  );
  testStudentId = sRes.rows[0].user_id;

  // Create an open test session
  const sessRes = await pool.query(
    `INSERT INTO sessions (module_code, lecturer_id, status)
     VALUES ('COSC99999', $1, 'open')
     RETURNING session_id`,
    [testLecturerId]
  );
  testSessionId = sessRes.rows[0].session_id;
});

afterAll(async () => {
  // Clean up
  await pool.query('DELETE FROM audit_log');
  await pool.query('DELETE FROM used_tokens');
  await pool.query('DELETE FROM attendance_records');
  await pool.query('DELETE FROM sessions WHERE module_code = $1', ['COSC99999']);
  await pool.query("DELETE FROM users WHERE email LIKE '%@test.ac.uk'");
  await pool.end();
});

// =============================================================
// SUITE 1: Authentication
// =============================================================
describe('POST /api/auth/login', () => {

  test('returns 400 if email or password missing', async () => {
    const res = await request(app)
      .post('/api/auth/login')
      .send({ email: 'only@email.com' });
    expect(res.status).toBe(400);
    expect(res.body.error).toMatch(/required/i);
  });

  test('returns 401 for non-existent user', async () => {
    const res = await request(app)
      .post('/api/auth/login')
      .send({ email: 'nobody@test.ac.uk', password: 'wrong' });
    expect(res.status).toBe(401);
  });

});

// =============================================================
// SUITE 2: QR Token Generation Endpoint
// =============================================================
describe('GET /api/sessions/:id/qr', () => {

  test('returns 401 without auth header', async () => {
    const res = await request(app)
      .get(`/api/sessions/${testSessionId}/qr`);
    expect(res.status).toBe(401);
  });

  test('returns 403 if student tries to generate QR', async () => {
    const studentToken = makeSessionToken(testStudentId, 'student');
    const res = await request(app)
      .get(`/api/sessions/${testSessionId}/qr`)
      .set('Authorization', `Bearer ${studentToken}`);
    expect(res.status).toBe(403);
  });

  test('returns a valid JWT token for lecturer', async () => {
    const lecturerToken = makeSessionToken(testLecturerId, 'lecturer');
    const res = await request(app)
      .get(`/api/sessions/${testSessionId}/qr`)
      .set('Authorization', `Bearer ${lecturerToken}`);

    expect(res.status).toBe(200);
    expect(res.body).toHaveProperty('token');
    expect(res.body.token.split('.')).toHaveLength(3);   // valid JWT structure
    expect(res.body.expiresIn).toBe(20);
  });

  test('returns 404 for non-existent session', async () => {
    const lecturerToken = makeSessionToken(testLecturerId, 'lecturer');
    const res = await request(app)
      .get('/api/sessions/999999/qr')
      .set('Authorization', `Bearer ${lecturerToken}`);
    expect(res.status).toBe(404);
  });

});

// =============================================================
// SUITE 3: Check-in Endpoint — Happy Path
// =============================================================
describe('POST /api/attendance/checkin — success', () => {

  test('records attendance for a valid token and authenticated student', async () => {
    const studentToken     = makeSessionToken(testStudentId, 'student');
    const { token: qrToken } = makeQRToken(testSessionId);

    const res = await request(app)
      .post('/api/attendance/checkin')
      .set('Authorization', `Bearer ${studentToken}`)
      .send({ token: qrToken });

    expect(res.status).toBe(200);
    expect(res.body.success).toBe(true);
    expect(res.body.message).toMatch(/attendance recorded/i);
  });

  test('attendance record exists in DB after successful check-in', async () => {
    const { rows } = await pool.query(
      'SELECT * FROM attendance_records WHERE session_id = $1 AND user_id = $2',
      [testSessionId, testStudentId]
    );
    expect(rows).toHaveLength(1);
    expect(rows[0].is_late).toBe(false);
  });

});

// =============================================================
// SUITE 4: Check-in Endpoint — Security Rejection Cases
// =============================================================
describe('POST /api/attendance/checkin — rejection cases', () => {

  // New student for isolation
  let student2Id;
  beforeAll(async () => {
    const r = await pool.query(
      `INSERT INTO users (email, password_hash, role, full_name, banner_id)
       VALUES ('student2@test.ac.uk', '$2b$12$fakehash', 'student', 'Student Two', 'STU002')
       RETURNING user_id`
    );
    student2Id = r.rows[0].user_id;
  });

  test('rejects missing token with 400', async () => {
    const studentToken = makeSessionToken(student2Id, 'student');
    const res = await request(app)
      .post('/api/attendance/checkin')
      .set('Authorization', `Bearer ${studentToken}`)
      .send({});
    expect(res.status).toBe(400);
  });

  test('rejects expired QR token with 401', async () => {
    const studentToken     = makeSessionToken(student2Id, 'student');
    const { token: qrToken } = makeQRToken(testSessionId, '-1s');  // already expired

    const res = await request(app)
      .post('/api/attendance/checkin')
      .set('Authorization', `Bearer ${studentToken}`)
      .send({ token: qrToken });

    expect(res.status).toBe(401);
    expect(res.body.error).toMatch(/expired/i);
  });

  test('rejects tampered QR token with 401', async () => {
    const studentToken = makeSessionToken(student2Id, 'student');
    // Build a JWT with wrong secret
    const badToken = jwt.sign(
      { sessionId: testSessionId, jti: uuidv4() },
      'wrong-secret',
      { algorithm: 'HS256', expiresIn: '20s' }
    );
    const res = await request(app)
      .post('/api/attendance/checkin')
      .set('Authorization', `Bearer ${studentToken}`)
      .send({ token: badToken });
    expect(res.status).toBe(401);
  });

  test('rejects replay of a previously used token with 409', async () => {
    const studentToken     = makeSessionToken(student2Id, 'student');
    const { token: qrToken } = makeQRToken(testSessionId);

    // First use → should succeed
    const first = await request(app)
      .post('/api/attendance/checkin')
      .set('Authorization', `Bearer ${studentToken}`)
      .send({ token: qrToken });
    expect(first.status).toBe(200);

    // Second use (replay) → must fail
    // Use a different student to avoid the duplicate-student check
    const student3Res = await pool.query(
      `INSERT INTO users (email, password_hash, role, full_name, banner_id)
       VALUES ('student3@test.ac.uk', '$2b$12$fakehash', 'student', 'Student Three', 'STU003')
       ON CONFLICT (email) DO UPDATE SET email = EXCLUDED.email
       RETURNING user_id`
    );
    const s3Token = makeSessionToken(student3Res.rows[0].user_id, 'student');

    const replay = await request(app)
      .post('/api/attendance/checkin')
      .set('Authorization', `Bearer ${s3Token}`)
      .send({ token: qrToken });

    expect(replay.status).toBe(409);
    expect(replay.body.error).toMatch(/already been used/i);
  });

  test('rejects duplicate check-in from same student with 409', async () => {
    const studentToken     = makeSessionToken(student2Id, 'student');
    const { token: qrToken } = makeQRToken(testSessionId);

    const res = await request(app)
      .post('/api/attendance/checkin')
      .set('Authorization', `Bearer ${studentToken}`)
      .send({ token: qrToken });

    expect(res.status).toBe(409);
    expect(res.body.error).toMatch(/already checked in/i);
  });

  test('rejects check-in for a closed session', async () => {
    // Create and immediately close a session
    const sessRes = await pool.query(
      `INSERT INTO sessions (module_code, lecturer_id, status)
       VALUES ('COSC88888', $1, 'closed')
       RETURNING session_id`,
      [testLecturerId]
    );
    const closedId = sessRes.rows[0].session_id;

    const studentToken     = makeSessionToken(student2Id, 'student');
    const { token: qrToken } = makeQRToken(closedId);

    const res = await request(app)
      .post('/api/attendance/checkin')
      .set('Authorization', `Bearer ${studentToken}`)
      .send({ token: qrToken });

    expect(res.status).toBe(404);
    expect(res.body.error).toMatch(/closed/i);
  });

});

// =============================================================
// SUITE 5: Race Condition — Concurrent Replay Attempts
// =============================================================
describe('Race condition — 10 concurrent replay attempts', () => {

  test('exactly one check-in succeeds; all others get 409', async () => {
    // Create 10 separate student users
    const students = await Promise.all(
      Array.from({ length: 10 }, (_, i) =>
        pool.query(
          `INSERT INTO users (email, password_hash, role, full_name, banner_id)
           VALUES ($1, '$2b$12$fakehash', 'student', $2, $3)
           ON CONFLICT (email) DO UPDATE SET email = EXCLUDED.email
           RETURNING user_id`,
          [`racestu${i}@test.ac.uk`, `Race Student ${i}`, `RACE00${i}`]
        ).then(r => r.rows[0].user_id)
      )
    );

    // Single QR token shared among all 10
    const { token: qrToken } = makeQRToken(testSessionId);

    const responses = await Promise.all(
      students.map(sid => {
        const sToken = makeSessionToken(sid, 'student');
        return request(app)
          .post('/api/attendance/checkin')
          .set('Authorization', `Bearer ${sToken}`)
          .send({ token: qrToken });
      })
    );

    const successes = responses.filter(r => r.status === 200);
    const conflicts = responses.filter(r => r.status === 409);

    expect(successes).toHaveLength(1);     // exactly one wins
    expect(conflicts).toHaveLength(9);     // all others are blocked
  }, 15000); // generous timeout for concurrent requests

});

// =============================================================
// SUITE 6: Session Management
// =============================================================
describe('POST /api/sessions + PATCH close', () => {

  test('creates a session and returns session_id', async () => {
    const lecturerToken = makeSessionToken(testLecturerId, 'lecturer');
    const res = await request(app)
      .post('/api/sessions')
      .set('Authorization', `Bearer ${lecturerToken}`)
      .send({ moduleCode: 'COSC77777', lateThresholdMinutes: 10 });
    expect(res.status).toBe(201);
    expect(res.body.session).toHaveProperty('session_id');
    expect(res.body.session.status).toBe('open');
  });

  test('creates session with PIN when enablePin=true', async () => {
    const lecturerToken = makeSessionToken(testLecturerId, 'lecturer');
    const res = await request(app)
      .post('/api/sessions')
      .set('Authorization', `Bearer ${lecturerToken}`)
      .send({ moduleCode: 'COSC66666', enablePin: true });
    expect(res.status).toBe(201);
    expect(res.body.pin).toMatch(/^\d{6}$/);
  });

  test('closes an open session', async () => {
    const lecturerToken = makeSessionToken(testLecturerId, 'lecturer');

    // Create it
    const create = await request(app)
      .post('/api/sessions')
      .set('Authorization', `Bearer ${lecturerToken}`)
      .send({ moduleCode: 'COSC55555' });
    const sid = create.body.session.session_id;

    // Close it
    const close = await request(app)
      .patch(`/api/sessions/${sid}/close`)
      .set('Authorization', `Bearer ${lecturerToken}`);
    expect(close.status).toBe(200);
    expect(close.body.session.status).toBe('closed');
  });

});

// =============================================================
// SUITE 7: CSV Export
// =============================================================
describe('GET /api/sessions/:id/export', () => {

  test('returns CSV with correct content-type', async () => {
    const lecturerToken = makeSessionToken(testLecturerId, 'lecturer');
    const res = await request(app)
      .get(`/api/sessions/${testSessionId}/export`)
      .set('Authorization', `Bearer ${lecturerToken}`);

    expect(res.status).toBe(200);
    expect(res.headers['content-type']).toMatch(/text\/csv/);
  });

  test('CSV contains header row with expected columns', async () => {
    const lecturerToken = makeSessionToken(testLecturerId, 'lecturer');
    const res = await request(app)
      .get(`/api/sessions/${testSessionId}/export`)
      .set('Authorization', `Bearer ${lecturerToken}`);

    const firstLine = res.text.replace('\uFEFF', '').split('\n')[0];
    expect(firstLine).toContain('Student Name');
    expect(firstLine).toContain('Banner ID');
    expect(firstLine).toContain('Late');
  });

  test('returns 403 if student tries to export', async () => {
    const studentToken = makeSessionToken(testStudentId, 'student');
    const res = await request(app)
      .get(`/api/sessions/${testSessionId}/export`)
      .set('Authorization', `Bearer ${studentToken}`);
    expect(res.status).toBe(403);
  });

});
