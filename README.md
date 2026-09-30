# Smart QR Attendance System
**Author:** Muhammad Abdul Rahman | UWS MSc Information Technology 2025-26

---

## Project Layout

```
qr_attendance_complete/
├── backend/          ← Node.js API  (run npm install here)
│   ├── package.json
│   ├── .env.example
│   ├── server.js
│   ├── app.js
│   ├── db.js
│   ├── routes/
│   ├── middleware/
│   ├── utils/
│   └── tests/
├── frontend/         ← HTML pages (served as static files by Express)
│   ├── student_scan.html
│   └── lecturer_dashboard.html
├── database/
│   └── schema.sql    ← Run against PostgreSQL first
└── diagrams/         ← draw.io source files
```

---

## Quick Start (3 steps)

### Step 1 — Database
```bash
createdb qr_attendance
psql -d qr_attendance -f database/schema.sql
```

### Step 2 — Backend
```bash
cd backend
cp .env.example .env
# Edit .env — set DATABASE_URL, SESSION_SECRET, QR_SECRET
npm install
npm run dev
```

Server starts at **http://localhost:3000**

### Step 3 — Frontend
Copy the HTML files into `backend/public/` (Express serves them automatically):
```bash
cp ../frontend/*.html backend/public/
```
Then open:
- **http://localhost:3000/student_scan.html** — Student scan page
- **http://localhost:3000/lecturer_dashboard.html** — Lecturer dashboard

---

## Generating Secrets

Run this command **twice** to get two separate secrets:
```bash
node -e "console.log(require('crypto').randomBytes(64).toString('hex'))"
```
Paste the first output as `SESSION_SECRET` and the second as `QR_SECRET` in your `.env`.

---

## Running Tests
```bash
cd backend
npm test              # all tests
npm run test:unit     # unit tests only (no DB needed)
npm run test:cov      # with coverage report
```

---

## API Quick Reference

| Method | Endpoint | Role | What it does |
|--------|----------|------|--------------|
| POST | `/api/auth/login` | — | Login → session JWT |
| GET | `/api/sessions/:id/qr` | Lecturer | Get rotating QR token |
| POST | `/api/attendance/checkin` | Student | Submit QR → record attendance |
| GET | `/api/sessions/:id/export` | Lecturer | Download CSV |
| GET | `/api/analytics/module/:code` | Lecturer | Attendance trends |
