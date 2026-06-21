// =============================================================
// db.js — PostgreSQL connection pool (node-postgres)
// =============================================================
'use strict';

const { Pool } = require('pg');

const pool = new Pool({
  connectionString : process.env.DATABASE_URL,
  // OR individual params (uncomment if DATABASE_URL not used):
  // host     : process.env.DB_HOST     || 'localhost',
  // port     : process.env.DB_PORT     || 5432,
  // database : process.env.DB_NAME     || 'qr_attendance',
  // user     : process.env.DB_USER     || 'postgres',
  // password : process.env.DB_PASSWORD,
  max              : 20,     // max pool size
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 2000,
  ssl: process.env.NODE_ENV === 'production'
    ? { rejectUnauthorized: false }
    : false,
});

pool.on('error', (err) => {
  console.error('Unexpected database pool error:', err.message);
});

module.exports = { pool };
