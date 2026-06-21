// =============================================================
// app.js — Express application configuration
// =============================================================
'use strict';

const express      = require('express');
const cors         = require('cors');
const helmet       = require('helmet');
const rateLimit    = require('express-rate-limit');
const winston      = require('winston');
const morgan       = require('morgan');

const authRoutes       = require('./routes/auth');
const sessionRoutes    = require('./routes/sessions');
const attendanceRoutes = require('./routes/attendance');
const analyticsRoutes  = require('./routes/analytics');
const { errorHandler } = require('./middleware/errorHandler');

const app = express();

// =============================================================
// Logger
// =============================================================
const logger = winston.createLogger({
  level: process.env.LOG_LEVEL || 'info',
  format: winston.format.combine(
    winston.format.timestamp(),
    winston.format.json()
  ),
  transports: [
    new winston.transports.File({ filename: 'logs/error.log', level: 'error' }),
    new winston.transports.File({ filename: 'logs/combined.log' }),
    new winston.transports.Console({ format: winston.format.simple() }),
  ],
});
app.set('logger', logger);

// =============================================================
// Security middleware
// =============================================================
app.use(helmet());
app.use(cors({
  origin: process.env.ALLOWED_ORIGINS
    ? process.env.ALLOWED_ORIGINS.split(',')
    : ['http://localhost:3000'],
  methods: ['GET', 'POST', 'PATCH', 'DELETE'],
  allowedHeaders: ['Content-Type', 'Authorization'],
}));

// General rate limit — 100 req / 15 min per IP
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 100,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many requests, please try again later.' },
});
app.use(limiter);

// Stricter limit for check-in endpoint
const checkinLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 10,
  message: { error: 'Too many check-in attempts.' },
});

// =============================================================
// Body parsing & static files
// =============================================================
app.use(express.json({ limit: '10kb' }));
app.use(express.urlencoded({ extended: false }));
app.use(morgan('combined', {
  stream: { write: (msg) => logger.http(msg.trim()) },
}));
app.use(express.static('public'));   // serves frontend HTML files

// =============================================================
// Routes
// =============================================================
app.use('/api/auth',       authRoutes);
app.use('/api/sessions',   sessionRoutes);
app.use('/api/attendance', checkinLimiter, attendanceRoutes);
app.use('/api/analytics',  analyticsRoutes);

// Health check
app.get('/health', (req, res) => res.json({
  status   : 'ok',
  timestamp: new Date().toISOString(),
  uptime   : process.uptime(),
}));

// 404
app.use((req, res) => res.status(404).json({ error: 'Route not found' }));

// Global error handler (must be last)
app.use(errorHandler);

module.exports = app;
