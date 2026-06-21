-- =============================================================
-- Smart QR Attendance System — PostgreSQL 15 Schema
-- Author: Muhammad Mujahid | Banner ID: B01800973
-- UWS MSc Computing Dissertation 2025-26
-- =============================================================

-- Extensions
CREATE EXTENSION IF NOT EXISTS "pgcrypto";   -- gen_random_uuid()
CREATE EXTENSION IF NOT EXISTS "pg_cron";    -- scheduled token cleanup

-- =============================================================
-- 1. USERS
-- =============================================================
CREATE TABLE IF NOT EXISTS users (
    user_id       SERIAL PRIMARY KEY,
    email         VARCHAR(255) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,          -- bcrypt, cost=12
    role          VARCHAR(20)  NOT NULL DEFAULT 'student'
                  CHECK (role IN ('student', 'lecturer', 'admin')),
    full_name     VARCHAR(255),
    banner_id     VARCHAR(20) UNIQUE,             -- UWS student/staff ID
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_users_email ON users(email);
CREATE INDEX idx_users_role  ON users(role);

-- =============================================================
-- 2. SESSIONS
-- =============================================================
CREATE TABLE IF NOT EXISTS sessions (
    session_id      SERIAL PRIMARY KEY,
    module_code     VARCHAR(30)  NOT NULL,
    module_name     VARCHAR(255),
    lecturer_id     INTEGER      NOT NULL REFERENCES users(user_id) ON DELETE RESTRICT,
    status          VARCHAR(10)  NOT NULL DEFAULT 'open'
                    CHECK (status IN ('open', 'closed')),
    start_time      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    late_threshold  TIMESTAMPTZ,                  -- NULL = no late marking
    end_time        TIMESTAMPTZ,
    session_pin     VARCHAR(6),                   -- NULL = PIN disabled
    room            VARCHAR(50),                  -- optional room label
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_sessions_module  ON sessions(module_code);
CREATE INDEX idx_sessions_status  ON sessions(status);
CREATE INDEX idx_sessions_lect    ON sessions(lecturer_id);

-- =============================================================
-- 3. ATTENDANCE RECORDS
-- =============================================================
CREATE TABLE IF NOT EXISTS attendance_records (
    record_id          SERIAL PRIMARY KEY,
    session_id         INTEGER      NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
    user_id            INTEGER      NOT NULL REFERENCES users(user_id)    ON DELETE CASCADE,
    check_in_time      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    is_late            BOOLEAN      NOT NULL DEFAULT FALSE,
    device_fingerprint TEXT,                      -- SHA-256 hash of browser attributes
    network_flag       BOOLEAN      NOT NULL DEFAULT FALSE,  -- TRUE if off-campus IP
    UNIQUE(session_id, user_id)                   -- one check-in per student per session
);

CREATE INDEX idx_attendance_session ON attendance_records(session_id);
CREATE INDEX idx_attendance_user    ON attendance_records(user_id);
CREATE INDEX idx_attendance_time    ON attendance_records(check_in_time);

-- =============================================================
-- 4. USED TOKENS (JWT jti blacklist for replay prevention)
-- =============================================================
CREATE TABLE IF NOT EXISTS used_tokens (
    jti          UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    session_id   INTEGER      NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
    expires_at   TIMESTAMPTZ  NOT NULL,
    network_flag BOOLEAN      NOT NULL DEFAULT FALSE
);

-- B-tree index on jti for O(log n) blacklist lookups
CREATE UNIQUE INDEX idx_used_tokens_jti ON used_tokens(jti);
-- Index for cleanup job efficiency
CREATE INDEX idx_used_tokens_exp ON used_tokens(expires_at);

-- =============================================================
-- 5. AUDIT LOG (optional — captures all security events)
-- =============================================================
CREATE TABLE IF NOT EXISTS audit_log (
    log_id      SERIAL PRIMARY KEY,
    event_type  VARCHAR(50) NOT NULL,   -- e.g. 'REPLAY_ATTEMPT', 'PROXY_DETECTED'
    session_id  INTEGER REFERENCES sessions(session_id),
    user_id     INTEGER REFERENCES users(user_id),
    jti         UUID,
    ip_address  INET,
    detail      TEXT,
    logged_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_audit_event   ON audit_log(event_type);
CREATE INDEX idx_audit_session ON audit_log(session_id);
CREATE INDEX idx_audit_time    ON audit_log(logged_at);

-- =============================================================
-- 6. HELPER VIEWS
-- =============================================================

-- Session summary view (used by analytics module)
CREATE OR REPLACE VIEW session_summary AS
SELECT
    s.session_id,
    s.module_code,
    s.module_name,
    s.start_time,
    s.status,
    u.full_name     AS lecturer_name,
    COUNT(ar.record_id)                             AS total_checked_in,
    COUNT(CASE WHEN ar.is_late THEN 1 END)          AS total_late,
    COUNT(ar.record_id) * 100.0 /
        NULLIF((SELECT COUNT(*) FROM users WHERE role = 'student'), 0)
                                                    AS attendance_pct
FROM sessions s
LEFT JOIN users u             ON s.lecturer_id = u.user_id
LEFT JOIN attendance_records ar ON s.session_id = ar.session_id
GROUP BY s.session_id, s.module_code, s.module_name,
         s.start_time, s.status, u.full_name;

-- Student attendance summary view
CREATE OR REPLACE VIEW student_attendance_summary AS
SELECT
    u.user_id,
    u.full_name,
    u.email,
    u.banner_id,
    s.module_code,
    COUNT(ar.record_id)                             AS sessions_attended,
    COUNT(CASE WHEN ar.is_late THEN 1 END)          AS sessions_late,
    (SELECT COUNT(*) FROM sessions
     WHERE module_code = s.module_code
       AND status = 'closed')                       AS total_sessions,
    COUNT(ar.record_id) * 100.0 /
        NULLIF((SELECT COUNT(*) FROM sessions
                WHERE module_code = s.module_code
                  AND status = 'closed'), 0)        AS attendance_pct
FROM users u
JOIN attendance_records ar ON u.user_id = ar.user_id
JOIN sessions s            ON ar.session_id = s.session_id
WHERE u.role = 'student'
GROUP BY u.user_id, u.full_name, u.email, u.banner_id, s.module_code;

-- =============================================================
-- 7. SCHEDULED CLEANUP (pg_cron — runs every 60 seconds)
-- =============================================================
SELECT cron.schedule(
    'purge-expired-tokens',
    '* * * * *',    -- every minute
    $$DELETE FROM used_tokens WHERE expires_at < NOW()$$
);

-- =============================================================
-- 8. SEED DATA (development / testing only)
-- =============================================================
INSERT INTO users (email, password_hash, role, full_name, banner_id)
VALUES
  ('admin@uws.ac.uk',
   '$2b$12$placeholder_hash_admin',  -- replace with real bcrypt hash
   'admin', 'System Admin', 'ADMIN001'),
  ('n.salau@uws.ac.uk',
   '$2b$12$placeholder_hash_lect',
   'lecturer', 'Dr Nurudeen Salau', 'STAFF001'),
  ('b01800973@studentmail.uws.ac.uk',
   '$2b$12$placeholder_hash_student',
   'student', 'Muhammad Mujahid', 'B01800973')
ON CONFLICT (email) DO NOTHING;
