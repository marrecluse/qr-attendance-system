// =============================================================
// middleware/errorHandler.js — Global Express error handler
// =============================================================
'use strict';

/**
 * errorHandler
 * Must be registered as the LAST middleware in app.js.
 * Converts thrown errors to consistent JSON responses.
 */
function errorHandler(err, req, res, next) {  // eslint-disable-line no-unused-vars
  const logger = req.app.get('logger');

  // Log full stack in development; abbreviated in production
  if (process.env.NODE_ENV !== 'production') {
    logger ? logger.error(err.stack) : console.error(err.stack);
  } else {
    logger ? logger.error(err.message) : console.error(err.message);
  }

  // PostgreSQL unique-violation → 409
  if (err.code === '23505') {
    return res.status(409).json({ error: 'Duplicate entry — resource already exists' });
  }

  // PostgreSQL foreign-key violation → 400
  if (err.code === '23503') {
    return res.status(400).json({ error: 'Referenced resource does not exist' });
  }

  // JWT errors (should already be handled upstream, but just in case)
  if (err.name === 'JsonWebTokenError')  return res.status(401).json({ error: 'Invalid token' });
  if (err.name === 'TokenExpiredError')  return res.status(401).json({ error: 'Token expired' });

  // Default 500
  const statusCode = err.statusCode || err.status || 500;
  res.status(statusCode).json({
    error: process.env.NODE_ENV === 'production'
      ? 'An internal server error occurred'
      : err.message || 'Unknown error',
  });
}

module.exports = { errorHandler };
