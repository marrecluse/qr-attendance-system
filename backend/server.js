// =============================================================
// server.js — Entry point for Smart QR Attendance System API
// Author: Muhammad Abdul Rahman | UWS MSc Information Technology 2025-26
// =============================================================
'use strict';

require('dotenv').config();
const app  = require('./app');
const { pool } = require('./db');

const PORT = process.env.PORT || 3000;

// Verify DB connection before starting server
pool.connect((err, client, release) => {
  if (err) {
    console.error('❌  Database connection failed:', err.message);
    process.exit(1);
  }
  release();
  console.log('✅  PostgreSQL connected');

  app.listen(PORT, () => {
    console.log(`🚀  Server running on port ${PORT}`);
    console.log(`📋  Environment: ${process.env.NODE_ENV || 'development'}`);
  });
});

// Graceful shutdown
process.on('SIGTERM', async () => {
  console.log('SIGTERM received — closing DB pool');
  await pool.end();
  process.exit(0);
});
