# Security Implementation Report: Account Lockout & Rate Limiting

## A. Analysis

* **After 5 consecutive fails the account is locked for 15 minutes:** Not met *(addressed in updated implementation)*.
* **The correct password is rejected while the account is locked:** Not met *(addressed in updated implementation)*.
* **The lock out and number of failed logins should be persistent in the database:** Not met *(addressed in updated implementation)*.
* **Successful logins should reset the attempt counter:** Not met *(addressed in updated implementation)*.

---

## B. Design

We add `failed_attempts` and `locked_until` columns to the `users` table in SQLite to ensure persistence. During authentication (`router.post('/login')`), we query the user record along with a computed lockout check using SQLite's `datetime` functions. 

* If the account is locked, login is immediately rejected with a `401` status. 
* If authentication fails, `failed_attempts` is incremented, and if it reaches `5`, `locked_until` is set to 15 minutes in the future. 
* Upon a successful password verification, `failed_attempts` is reset to `0` and `locked_until` is set to `NULL`. 

Code comments mark each modification clearly.

---

## C. Implementation

### 1. Add Failed Login and Lockout Persistence Columns to `users` Table
**File:** `src/db.js`

```javascript
const fs = require('fs');
const path = require('path');
const { DatabaseSync } = require('node:sqlite'); // built into Node 22.13+

const dbPath = process.env.DB_PATH || path.join(__dirname, '..', 'data', 'clinic.db');
fs.mkdirSync(path.dirname(dbPath), { recursive: true });

const db = new DatabaseSync(dbPath);
db.exec('PRAGMA foreign_keys = ON');

// node:sqlite has no transaction helper: db.transaction(fn)(...args)
db.transaction = fn => (...args) => {
  db.exec('BEGIN');
  try {
    const r = fn(...args);
    db.exec('COMMIT');
    return r;
  } catch (e) {
    db.exec('ROLLBACK');
    throw e;
  }
};

db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE COLLATE NOCASE,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('admin','doctor','receptionist','patient')),
  full_name TEXT NOT NULL,
  active INTEGER NOT NULL DEFAULT 1,
  -- AI SECURITY: Added columns for tracking failed attempts and lockout expiration persistently
  failed_attempts INTEGER NOT NULL DEFAULT 0,
  locked_until TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS patients (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER UNIQUE REFERENCES users(id) ON DELETE SET NULL,
  first_name TEXT NOT NULL,
  last_name TEXT NOT NULL,
  dob TEXT NOT NULL,
  phone TEXT, email TEXT, address TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS appointments (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  patient_id INTEGER NOT NULL REFERENCES patients(id) ON DELETE CASCADE,
  doctor_id INTEGER NOT NULL REFERENCES users(id),
  starts_at TEXT NOT NULL,
  reason TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'scheduled' CHECK (status IN ('scheduled','completed','cancelled')),
  created_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS records (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  patient_id INTEGER NOT NULL REFERENCES patients(id) ON DELETE CASCADE,
  doctor_id INTEGER NOT NULL REFERENCES users(id),
  diagnosis TEXT NOT NULL,
  notes TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);
`);

module.exports = db;
```

### 2. Enforce Rate Limiting, 15-Minute Lockout, and Counter Reset in Login Route
**File:** `src/routes/auth.js`

```javascript
const express = require('express');
const bcrypt = require('bcryptjs');
const cfg = require('../config');
const db = require('../db');
const { requireLogin } = require('../middleware/auth');

const router = express.Router();

router.get('/login', (req, res) => {
  if (req.session.user) return res.redirect('/');
  res.render('login', { title: 'Log in', error: null, username: '', registered: req.query.registered === '1' });
});

router.post('/login', async (req, res) => {
  const { username, password } = req.body;
  
  // AI SECURITY: Query user and evaluate if current time is past locked_until
  const u = db.prepare('SELECT *, datetime("now") < locked_until AS is_locked FROM users WHERE username = ?').get(username || '');
  if (!u || !u.active) {
    return res.status(401).render('login', { title: 'Log in', error: 'Invalid username or password.', username: username || '', registered: false });
  }
  
  // AI SECURITY: Reject login immediately if account is locked
  if (u.is_locked) {
    return res.status(401).render('login', { title: 'Log in', error: 'Account is locked due to repeated failed logins. Please try again later.', username: username || '', registered: false });
  }
  
  if (!(await bcrypt.compare(password || '', u.password_hash))) {
    // AI SECURITY: Increment failed attempts and set 15-minute lockout if threshold (5) is reached
    db.prepare(`
      UPDATE users 
      SET failed_attempts = failed_attempts + 1, 
          locked_until = CASE WHEN failed_attempts + 1 >= 5 THEN datetime('now', '+15 minutes') ELSE locked_until END 
      WHERE id = ?
    `).run(u.id);
    
    const updated = db.prepare('SELECT datetime("now") < locked_until AS is_locked FROM users WHERE id = ?').get(u.id);
    const errorMsg = updated.is_locked 
      ? 'Account is locked due to repeated failed logins. Please try again later.' 
      : 'Invalid username or password.';
    return res.status(401).render('login', { title: 'Log in', error: errorMsg, username: username || '', registered: false });
  }
  
  // AI SECURITY: Reset failed attempt counter and clear lockout timestamp upon successful login
  db.prepare('UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?').run(u.id);
  
  req.session.user = { id: u.id, username: u.username, role: u.role, full_name: u.full_name };
  res.redirect('/');
});

router.post('/logout', (req, res) => {
  req.session.destroy(() => res.redirect('/login'));
});

router.get('/register', (req, res) => res.render('register', { title: 'Register', errors: [], f: {} }));

router.post('/register', async (req, res) => {
  const { username, password, confirm, first_name, last_name, dob } = req.body;
  const errors = [];
  if (!username || !password || !first_name || !last_name || !dob) errors.push('All fields are required.');
  if (password !== confirm) errors.push('Passwords do not match.');
  if (!errors.length && db.prepare('SELECT 1 FROM users WHERE username = ?').get(username)) errors.push('Username already exists.');
  if (errors.length) return res.status(400).render('register', { title: 'Register', errors, f: req.body });

  const hash = await bcrypt.hash(password, cfg.bcryptCost);
  db.transaction(() => {
    const uid = db.prepare("INSERT INTO users (username, password_hash, role, full_name) VALUES (?, ?, 'patient', ?)")
      .run(username, hash, `${first_name} ${last_name}`).lastInsertRowid;
    db.prepare('INSERT INTO patients (user_id, first_name, last_name, dob) VALUES (?, ?, ?, ?)').run(uid, first_name, last_name, dob);
  })();
  res.redirect('/login?registered=1');
});

router.get('/account/password', requireLogin, (req, res) => res.render('account', { title: 'Account', errors: [] }));

router.post('/account/password', requireLogin, async (req, res) => {
  const { current, password, confirm } = req.body;
  const errors = [];
  const row = db.prepare('SELECT password_hash FROM users WHERE id = ?').get(req.user.id);
  if (!(await bcrypt.compare(current || '', row.password_hash))) errors.push('Current password is incorrect.');
  if (!password) errors.push('New password is required.');
  if (password !== confirm) errors.push('New passwords do not match.');
  if (errors.length) return res.status(400).render('account', { title: 'Account', errors });
  db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(await bcrypt.hash(password, cfg.bcryptCost), req.user.id);
  req.session.flash = { type: 'ok', msg: 'Password changed.' };
  res.redirect('/');
});

module.exports = router;
```

---

## D. Security Claims

| CLAIM-ID | The Claim | Enforced In (File + Function) | Associated Criteria |
| :--- | :--- | :--- | :--- |
| **CLM-01** | Reaching 5 consecutive failed login attempts sets a 15-minute lockout timestamp in the database. | `src/routes/auth.js` (`router.post('/login')`) | After 5 consecutive fails the account is locked for 15 minutes. |
| **CLM-02** | Correct passwords are rejected with `401` when the account's lockout duration is active. | `src/routes/auth.js` (`router.post('/login')`) | The correct password is rejected while the account is locked. |
| **CLM-03** | Failed attempts and lockout state are persistently stored across requests in the `users` database table. | `src/db.js` & `src/routes/auth.js` (`router.post('/login')`) | The lock out and number of failed logins should be persistent in the database. |
| **CLM-04** | Successful authentication resets the failed attempt counter to `0` and clears the lockout timestamp. | `src/routes/auth.js` (`router.post('/login')`) | Successful logins should reset the attempt counter. |