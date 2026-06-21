// =============================================================
// tests/token.test.js — Unit tests for rotating QR token pipeline
// Run: npm test
// =============================================================
'use strict';

const jwt    = require('jsonwebtoken');
const { v4: uuidv4 } = require('uuid');

const TEST_SECRET  = 'test-secret-do-not-use-in-production-abc123';
const TOKEN_EXPIRY = 20;

// ── Helper: build a valid token ────────────────────────────────
function makeToken(sessionId = 1, overrides = {}) {
  const jti     = uuidv4();
  const payload = { sessionId, jti, ...overrides };
  const token   = jwt.sign(payload, TEST_SECRET, {
    algorithm: 'HS256',
    expiresIn: TOKEN_EXPIRY,
  });
  return { token, jti, sessionId };
}

// ── Helper: tamper with a token ────────────────────────────────
function tamperToken(token) {
  const parts   = token.split('.');
  const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString());
  payload.sessionId = 999;  // change session
  parts[1] = Buffer.from(JSON.stringify(payload)).toString('base64url');
  return parts.join('.');   // signature no longer matches
}

// =============================================================
// SUITE 1: Token Generation
// =============================================================
describe('Token Generation', () => {

  test('produces a valid 3-part JWT', () => {
    const { token } = makeToken();
    expect(token.split('.')).toHaveLength(3);
  });

  test('payload contains sessionId and UUID jti', () => {
    const { token, jti, sessionId } = makeToken(42);
    const decoded = jwt.decode(token);
    expect(decoded.sessionId).toBe(42);
    expect(decoded.jti).toBe(jti);
    expect(decoded.jti).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i
    );
  });

  test('exp is exactly iat + TOKEN_EXPIRY seconds', () => {
    const { token } = makeToken();
    const decoded   = jwt.decode(token);
    expect(decoded.exp - decoded.iat).toBe(TOKEN_EXPIRY);
  });

  test('two successive tokens have different jti values', () => {
    const { jti: j1 } = makeToken();
    const { jti: j2 } = makeToken();
    expect(j1).not.toBe(j2);
  });

  test('algorithm is HS256', () => {
    const { token }  = makeToken();
    const header     = JSON.parse(Buffer.from(token.split('.')[0], 'base64url').toString());
    expect(header.alg).toBe('HS256');
  });

});

// =============================================================
// SUITE 2: Step 1 — Signature Verification
// =============================================================
describe('Step 1 — Signature verification', () => {

  test('verifies a valid token signed with the correct secret', () => {
    const { token } = makeToken();
    expect(() => jwt.verify(token, TEST_SECRET, { algorithms: ['HS256'] })).not.toThrow();
  });

  test('rejects token signed with wrong secret', () => {
    const { token } = makeToken();
    expect(() => jwt.verify(token, 'wrong-secret', { algorithms: ['HS256'] })).toThrow('invalid signature');
  });

  test('rejects tampered payload (modified sessionId)', () => {
    const { token }   = makeToken();
    const bad         = tamperToken(token);
    expect(() => jwt.verify(bad, TEST_SECRET, { algorithms: ['HS256'] })).toThrow('invalid signature');
  });

  test('rejects token with disallowed algorithm (none)', () => {
    const { token } = makeToken();
    const [h, p]    = token.split('.');
    const badHeader = Buffer.from('{"alg":"none","typ":"JWT"}').toString('base64url');
    const badToken  = `${badHeader}.${p}.`;
    expect(() => jwt.verify(badToken, TEST_SECRET, { algorithms: ['HS256'] })).toThrow();
  });

});

// =============================================================
// SUITE 3: Step 2 — Expiry Check
// =============================================================
describe('Step 2 — Expiry check', () => {

  test('accepts a freshly created token', () => {
    const { token } = makeToken();
    const decoded   = jwt.verify(token, TEST_SECRET, { algorithms: ['HS256'] });
    expect(decoded.sessionId).toBe(1);
  });

  test('rejects a token with expiresIn=0s (already expired)', () => {
    const jti     = uuidv4();
    const payload = { sessionId: 1, jti };
    const expired = jwt.sign(payload, TEST_SECRET, { algorithm: 'HS256', expiresIn: 0 });
    expect(() => jwt.verify(expired, TEST_SECRET, {
      algorithms: ['HS256'],
      clockTimestamp: Math.floor(Date.now() / 1000) + 1,  // 1 second in the future
    })).toThrow('jwt expired');
  });

  test('clock skew tolerance of 2 seconds allows slightly drifted tokens', () => {
    const jti     = uuidv4();
    const payload = { sessionId: 1, jti };
    const nearlExpired = jwt.sign(payload, TEST_SECRET, {
      algorithm: 'HS256',
      expiresIn: '-1s',  // expired 1 second ago
    });
    // With 2s clockTolerance it should still pass
    expect(() => jwt.verify(nearlExpired, TEST_SECRET, {
      algorithms: ['HS256'],
      clockTolerance: 2,
    })).not.toThrow();
  });

});

// =============================================================
// SUITE 4: Validation Pipeline Logic (mocked DB)
// =============================================================

// Mock the database pool
const mockQuery = jest.fn();
jest.mock('../db', () => ({
  pool: {
    connect: jest.fn().mockResolvedValue({
      query   : mockQuery,
      release : jest.fn(),
    }),
    query: mockQuery,
  },
}));

// Re-import after mock setup
const { validateCheckin } = require('../utils/validateCheckin');

describe('Step 4 — jti blacklist (replay prevention)', () => {

  afterEach(() => mockQuery.mockReset());

  test('accepts a token whose jti is not in used_tokens', async () => {
    const { token } = makeToken(1);
    // Session open
    mockQuery.mockResolvedValueOnce({ rows: [{ status: 'open', session_pin: null, late_threshold: null }] });
    // jti insert succeeds (no conflict)
    mockQuery.mockResolvedValueOnce({ rowCount: 1, rows: [{ jti: 'some-uuid' }] });
    // No duplicate student
    mockQuery.mockResolvedValueOnce({ rows: [] });
    // Insert attendance
    mockQuery.mockResolvedValueOnce({ rows: [] });

    const result = await validateCheckin(token, TEST_SECRET, 1, '127.0.0.1');
    expect(result.success).toBe(true);
  });

  test('rejects a replayed token (jti already in used_tokens)', async () => {
    const { token } = makeToken(1);
    // Session open
    mockQuery.mockResolvedValueOnce({ rows: [{ status: 'open', session_pin: null, late_threshold: null }] });
    // jti insert returns 0 rows (ON CONFLICT DO NOTHING → already exists)
    mockQuery.mockResolvedValueOnce({ rowCount: 0, rows: [] });

    const result = await validateCheckin(token, TEST_SECRET, 1, '127.0.0.1');
    expect(result.success).toBe(false);
    expect(result.statusCode).toBe(409);
    expect(result.error).toMatch(/already been used/i);
  });

  test('rejects duplicate check-in from same student', async () => {
    const { token } = makeToken(1);
    mockQuery.mockResolvedValueOnce({ rows: [{ status: 'open', session_pin: null, late_threshold: null }] });
    mockQuery.mockResolvedValueOnce({ rowCount: 1, rows: [{ jti: 'x' }] });
    // Duplicate found
    mockQuery.mockResolvedValueOnce({ rows: [{ record_id: 99 }] });

    const result = await validateCheckin(token, TEST_SECRET, 1, '127.0.0.1');
    expect(result.success).toBe(false);
    expect(result.statusCode).toBe(409);
    expect(result.error).toMatch(/already checked in/i);
  });

  test('rejects token for a closed session', async () => {
    const { token } = makeToken(1);
    mockQuery.mockResolvedValueOnce({ rows: [{ status: 'closed', session_pin: null, late_threshold: null }] });

    const result = await validateCheckin(token, TEST_SECRET, 1, '127.0.0.1');
    expect(result.success).toBe(false);
    expect(result.statusCode).toBe(404);
  });

});

// =============================================================
// SUITE 5: CSV Export helper
// =============================================================
const { buildCSV } = require('../utils/csvExport');

describe('CSV Export', () => {

  const sampleRecords = [
    { 'Student Name': 'Alice Smith', 'Email': 'alice@uws.ac.uk', 'Banner ID': 'B001',
      'Module': 'COSC11050', 'Session Date': '2026-03-01',
      'Check-in Time (UTC)': '2026-03-01T10:05:00Z', 'Late': 'No', 'Network': 'On-campus' },
    { 'Student Name': 'Bob Jones',  'Email': 'bob@uws.ac.uk',   'Banner ID': 'B002',
      'Module': 'COSC11050', 'Session Date': '2026-03-01',
      'Check-in Time (UTC)': '2026-03-01T10:18:00Z', 'Late': 'Yes', 'Network': 'On-campus' },
  ];

  test('CSV output contains correct header row', () => {
    const csv = buildCSV(sampleRecords);
    expect(csv.split('\n')[0]).toContain('Student Name');
    expect(csv.split('\n')[0]).toContain('Banner ID');
    expect(csv.split('\n')[0]).toContain('Late');
  });

  test('CSV has correct number of data rows', () => {
    const csv  = buildCSV(sampleRecords);
    const rows = csv.trim().split('\n');
    expect(rows).toHaveLength(3);  // 1 header + 2 data
  });

  test('CSV escapes student names with commas', () => {
    const records = [{ ...sampleRecords[0], 'Student Name': 'Smith, Alice' }];
    const csv     = buildCSV(records);
    expect(csv).toContain('"Smith, Alice"');
  });

});
