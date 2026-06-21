// =============================================================
// middleware/auth.js — JWT authentication + RBAC middleware
// =============================================================
'use strict';

const jwt = require('jsonwebtoken');
const SESSION_SECRET = process.env.SESSION_SECRET;

/**
 * authenticateJWT
 * Verifies the Bearer token in the Authorization header.
 * Attaches decoded payload to req.user on success.
 */
function authenticateJWT(req, res, next) {
  const authHeader = req.headers['authorization'];
  if (!authHeader || !authHeader.startsWith('Bearer '))
    return res.status(401).json({ error: 'Authorization header missing or malformed' });

  const token = authHeader.slice(7);
  try {
    const decoded = jwt.verify(token, SESSION_SECRET, { algorithms: ['HS256'] });
    req.user = decoded;   // { userId, role, email, iat, exp }
    next();
  } catch (err) {
    return res.status(401).json({ error: 'Invalid or expired session token' });
  }
}

/**
 * requireRole(...roles)
 * Middleware factory — restricts route to specified roles.
 * Usage: requireRole('lecturer', 'admin')
 */
function requireRole(...roles) {
  return (req, res, next) => {
    if (!req.user) return res.status(401).json({ error: 'Not authenticated' });
    if (!roles.includes(req.user.role))
      return res.status(403).json({
        error: `Access denied. Required role: ${roles.join(' or ')}`,
      });
    next();
  };
}

module.exports = { authenticateJWT, requireRole };
