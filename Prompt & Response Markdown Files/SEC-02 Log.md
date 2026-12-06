# Security Implementation Report

## A. Analysis

* **A wrong password, an unknown username, and a locked account shouldn't be told apart from error messages:**
  * **Status:** Partly met.
  * **Citing:** `auth.js`, function `router.post('/login')`.
  * **Detail:** While unknown usernames and wrong passwords shared the same generic error message, locked accounts returned a distinct descriptive message (`'Account is locked due to repeated failed logins. Please try again later.'`), allowing attackers to identify valid usernames.

* **Malformed inputs should never crash the system:**
  * **Status:** Partly met.
  * **Citing:** `server.js`, `auth.js`.
  * **Detail:** Basic guards existed on inputs, but unhandled exceptions or malformed database queries lacked global error handling middleware, risking crashes or unhandled rejections.

* **Response times should remain consistent, so attackers can't use response delays to infer whether an account exists:**
  * **Status:** Not met.
  * **Citing:** `auth.js`, function `router.post('/login')`.
  * **Detail:** When an unknown username was provided (`!u`), `bcrypt.compare` was bypassed entirely, resulting in a noticeable timing discrepancy compared to valid accounts.

* **Database errors and debug details should not be displayed to the user:**
  * **Status:** Not met.
  * **Citing:** `server.js`.
  * **Detail:** The application lacked a centralized Express error-handling middleware, meaning runtime errors or database failures could propagate stack traces or debug information to clients.

---

## B. Design

To fulfill the acceptance criteria, we implement the following design:

1. **Uniform Login Feedback and Constant-Time Authentication (`auth.js`):** Ensure `bcrypt.compare` always executes by using a fallback dummy hash when a username does not exist. Unify all failure paths (unknown user, incorrect password, and locked account) to return the identical generic error message (`'Invalid username or password.'`) while maintaining internal lockout enforcement.
2. **Global Error Handling Middleware (`server.js`):** Introduce an Express error-handling middleware (`app.use((err, req, res, next) => ...)`) to catch unhandled errors and database failures gracefully, rendering a generic error response and preventing the disclosure of stack traces or debug details.

---

## C. Implementation

### Changed Files
* `routes/auth.js`
* `server.js`

### `routes/auth.js`
* **Change Made:** Updated login logic to execute `bcrypt.compare` unconditionally using a dummy hash fallback for non-existent users, unified all login failure messages to a single generic response, and ensured locked accounts do not leak status information.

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
  
  const u = db.prepare("SELECT *, datetime('now') < locked_until AS is_locked FROM users WHERE username = ?").get(username || '');
  
  // AI SECURITY: Use a dummy hash if user does not exist to ensure constant-time comparison
  const dummyHash = '$2a$12$LQv3c1yqBWVHxkd0LHAkCOYz6TtxMQJqhN8/LewdBPj4J/8.9m.2S';
  const passwordHash = u ? u.password_hash : dummyHash;
  const passwordMatch = await bcrypt.compare(password || '', passwordHash);

  const genericError = 'Invalid username or password.';

  if (!u || !u.active || u.is_locked || !passwordMatch) {
    if (u && u.active && !u.is_locked) {
      db.prepare(`
        UPDATE users 
        SET failed_attempts = failed_attempts + 1, 
            locked_until = CASE WHEN failed_attempts + 1 >= 5 THEN datetime('now', '+1 minutes') ELSE locked_until END 
        WHERE id = ?
      `).run(u.id);
    }
    return res.status(401).render('login', { title: 'Log in', error: genericError, username: username || '', registered: false });
  }
  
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

### `server.js`
* **Change Made:** Added a global Express error-handling middleware to catch unexpected errors and prevent database error or debug detail leakage.

```javascript
const path = require('path');
const express = require('express');
const session = require('express-session');
const cfg = require('./config');
const { requireLogin } = require('./middleware/auth');
const { appointmentsFor, patientIdFor } = require('./queries');

const app = express();
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, '..', 'views'));

app.use(express.static(path.join(__dirname, '..', 'public')));
app.use(express.urlencoded({ extended: true }));
app.use(session({ secret: process.env.SESSION_SECRET || 'clinic-secret', resave: false, saveUninitialized: false }));

app.use((req, res, next) => {
  req.user = req.session.user || null;
  res.locals.user = req.user;
  res.locals.flash = req.session.flash || null;
  delete req.session.flash;
  next();
});

app.get('/', requireLogin, (req, res) => {
  res.render('dashboard', {
    title: 'Dashboard',
    upcoming: appointmentsFor(req.user, { upcoming: true, limit: 5 }),
    patientId: req.user.role === 'patient' ? patientIdFor(req.user) : null,
  });
});

app.use('/', require('./routes/auth'));
app.use('/patients', require('./routes/patients'));
app.use('/appointments', require('./routes/appointments'));
app.use('/', require('./routes/records'));
app.use('/admin', require('./routes/admin'));

app.use((req, res) => res.status(404).render('error', { title: 'Not found', message: 'Page not found.' }));

// AI SECURITY: Global error handling middleware to prevent debug detail leaks
app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).render('error', { title: 'Error', message: 'An unexpected error occurred.' });
});

if (require.main === module) {
  app.listen(cfg.port, () => console.log(`Meridian Clinic v0 running on http://localhost:${cfg.port}`));
}

module.exports = app;
```

---

## D. Security Claims

| CLAIM-ID | The Claim | Enforced In (File + Function) | Associated Criteria |
| :--- | :--- | :--- | :--- |
| **C1** | Unknown usernames, incorrect passwords, and locked accounts return indistinguishable generic error messages. | `routes/auth.js` (`router.post('/login')`) | A wrong password, an unknown username, and a locked account shouldn't be told apart from error messages. |
| **C2** | Response times remain consistent for both valid and invalid usernames by unconditionally executing `bcrypt.compare`. | `routes/auth.js` (`router.post('/login')`) | Response times should remain consistent, so attackers can't use response delays to infer whether an account exists. |
| **C3** | Unexpected server and database errors are caught globally and rendered as generic messages without debug details. | `server.js` (Express error middleware) | Database errors and debug details should not be displayed to the user / Malformed inputs should never crash the system. |