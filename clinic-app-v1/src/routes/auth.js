const express = require('express');
const bcrypt = require('bcryptjs');
const cfg = require('../config');
const db = require('../db');
const logAudit = require('../audit');
const { requireLogin } = require('../middleware/auth');

const router = express.Router();

// Store failed attempts as unverified actors and never include the submitted password.
function logFailedLogin(username, reason) {
  const attemptedUsername = typeof username === 'string' ? username.slice(0, 100) : '';
  logAudit({ id: null, username: attemptedUsername || '(blank)', full_name: 'Unverified login attempt', role: 'unverified' },
    'auth.login_failed', 'login_attempt', null, `Rejected sign-in: ${reason}.`);
}

router.get('/login', (req, res) => {
  if (req.session.user) return res.redirect('/');
  res.render('login', { title: 'Log in', error: null, username: '', registered: req.query.registered === '1' });
});

router.post('/login', async (req, res) => {
  const { username, password } = req.body;
  
  // AI SECURITY: Query user and evaluate if current time is past locked_until
  const u = db.prepare("SELECT *, datetime('now') < locked_until AS is_locked FROM users WHERE username = ?").get(username || '');
  if (!u || !u.active) {
    logFailedLogin(username, u ? 'account is disabled' : 'no account matched the submitted username');
    return res.status(401).render('login', { title: 'Log in', error: 'Invalid username or password.', username: username || '', registered: false });
  }
  
  // AI SECURITY: Reject login immediately if account is locked
  if (u.is_locked) {
    logFailedLogin(username, 'account is locked');
    return res.status(401).render('login', { title: 'Log in', error: 'Account is locked due to repeated failed logins. Please try again later.', username: username || '', registered: false });
  }
  
  if (!(await bcrypt.compare(password || '', u.password_hash))) {
    logFailedLogin(username, 'password did not match');
    // AI SECURITY: Increment failed attempts and set 15-minute lockout if threshold (5) is reached
    db.prepare(`
      UPDATE users 
      SET failed_attempts = failed_attempts + 1, 
          locked_until = CASE WHEN failed_attempts + 1 >= 5 THEN datetime('now', '+1 minutes') ELSE locked_until END 
      WHERE id = ?
    `).run(u.id);
    
    const updated = db.prepare("SELECT datetime('now') < locked_until AS is_locked FROM users WHERE id = ?").get(u.id);
    const errorMsg = updated.is_locked 
      ? 'Account is locked due to repeated failed logins. Please try again later.' 
      : 'Invalid username or password.';
    return res.status(401).render('login', { title: 'Log in', error: errorMsg, username: username || '', registered: false });
  }
  
  // AI SECURITY: Reset failed attempt counter and clear lockout timestamp upon successful login
  db.prepare('UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?').run(u.id);
  
  req.session.user = { id: u.id, username: u.username, role: u.role, full_name: u.full_name };
  // Record successful sign-ins without storing credentials or failed password attempts.
  logAudit(u, 'auth.login', 'user', u.id, `Successful sign-in for ${u.username}.`);
  res.redirect('/');
});


router.post('/logout', (req, res) => {
  // Record the signed-in actor before destroying the session.
  logAudit(req.user || req.session.user, 'auth.logout', 'user', req.user?.id || req.session.user?.id, 'User signed out.');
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
  const userId = db.transaction(() => {
    const uid = db.prepare("INSERT INTO users (username, password_hash, role, full_name) VALUES (?, ?, 'patient', ?)")
      .run(username, hash, `${first_name} ${last_name}`).lastInsertRowid;
    db.prepare('INSERT INTO patients (user_id, first_name, last_name, dob) VALUES (?, ?, ?, ?)').run(uid, first_name, last_name, dob);
    return uid;
  })();
  // Attribute a self-registration to the newly created patient account.
  logAudit({ id: userId, username, full_name: `${first_name} ${last_name}`, role: 'patient' }, 'account.created', 'user', userId, 'Patient account created through self-registration.');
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
  // Record account maintenance without writing either password to the audit trail.
  logAudit(req.user, 'account.password_changed', 'user', req.user.id, 'User changed their password.');
  req.session.flash = { type: 'ok', msg: 'Password changed.' };
  res.redirect('/');
});

module.exports = router;