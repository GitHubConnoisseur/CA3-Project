const express = require('express');
const bcrypt = require('bcryptjs');
const cfg = require('../config');
const db = require('../db');
const logAudit = require('../audit');
const { requireLogin, requireRole } = require('../middleware/auth');

const STAFF_ROLES = ['admin', 'doctor', 'receptionist'];
const router = express.Router();
router.use(requireLogin, requireRole('admin'));

// AI SECURITY: SEC-05 - Enforce max lengths on admin user inputs
function exceedsMax(val, max) {
  return typeof val === 'string' && val.length > max;
}

// AI SECURITY: SEC-06 - Enforce minimum length, upper/lowercase, and special character rules
function validatePasswordPolicy(password) {
  if (typeof password !== 'string' || password.length < 8) {
    return 'Password must be at least 8 characters long.';
  }
  if (!/[a-z]/.test(password) || !/[A-Z]/.test(password)) {
    return 'Password must include both uppercase and lowercase letters.';
  }
  if (!/[^A-Za-z0-9]/.test(password)) {
    return 'Password must include at least one special character.';
  }
  return null;
}

router.get('/users', (req, res) => {
  const users = db.prepare('SELECT id, username, full_name, role, active, created_at FROM users ORDER BY role, username').all();
  res.render('admin/users', { title: 'Users', users });
});

// Show recent audit activity to administrators only (the router requires the admin role).
router.get('/logs', (req, res) => {
  const logs = db.prepare('SELECT * FROM audit_logs ORDER BY id DESC LIMIT 500').all();
  res.render('admin/logs', { title: 'Audit log', logs });
});

router.get('/users/new', (req, res) =>
  res.render('admin/user_form', { title: 'New staff account', target: {}, errors: [], action: '/admin/users', roles: STAFF_ROLES }));

router.post('/users', async (req, res) => {
  const { username, full_name, role, password } = req.body;
  const errors = [];
  if (!username || !full_name || !role || !password) {
    errors.push('All fields are required.');
  }
  // AI SECURITY: SEC-05 - Enforce max lengths on admin account creation
  if (exceedsMax(username, 30)) errors.push('Username must be 30 characters or fewer.');
  if (exceedsMax(full_name, 120)) errors.push('Full name must be 120 characters or fewer.');
  if (exceedsMax(password, 128)) errors.push('Password must be 128 characters or fewer.');
  // AI SECURITY: SEC-06 - Allow only valid STAFF_ROLES on account creation
  if (role && !STAFF_ROLES.includes(role)) {
    errors.push('Invalid role.');
  }
  // AI SECURITY: SEC-06 - Enforce password strength policy on staff account creation
  if (password) {
    const pwErr = validatePasswordPolicy(password);
    if (pwErr) errors.push(pwErr);
  }
  if (!errors.length && db.prepare('SELECT 1 FROM users WHERE username = ?').get(username)) {
    errors.push('Username already exists.');
  }
  if (errors.length) {
    return res.status(400).render('admin/user_form', { title: 'New staff account', target: req.body, errors, action: '/admin/users', roles: STAFF_ROLES });
  }
  const result = db.prepare('INSERT INTO users (username, password_hash, role, full_name) VALUES (?, ?, ?, ?)')
    .run(username, await bcrypt.hash(password, cfg.bcryptCost), role, full_name);
  // Attribute staff account creation to the administrator and identify the new account.
  logAudit(req.user, 'account.created', 'user', result.lastInsertRowid, `Created ${role} account ${username} (${full_name}).`);
  req.session.flash = { type: 'ok', msg: 'Account created.' };
  res.redirect('/admin/users');
});

router.get('/users/:id/edit', (req, res) => {
  const t = db.prepare('SELECT id, username, full_name, role, active FROM users WHERE id = ?').get(req.params.id);
  if (!t) return res.status(404).render('error', { title: 'Not found', message: 'User not found.' });
  res.render('admin/user_form', { title: 'Edit account', target: t, errors: [], action: `/admin/users/${t.id}`, roles: STAFF_ROLES });
});

router.post('/users/:id', async (req, res) => {
  const { full_name, role, password } = req.body;
  const t = db.prepare('SELECT * FROM users WHERE id = ?').get(req.params.id);
  if (!t) return res.status(404).render('error', { title: 'Not found', message: 'User not found.' });
  const isSelf = Number(t.id) === Number(req.user.id);
  const active = req.body.active === '1' ? 1 : 0;
  const updatedName = full_name || t.full_name;
  const updatedRole = role || t.role;
  const errors = [];

  // AI SECURITY: SEC-05 - Enforce max lengths on admin account update
  if (full_name && exceedsMax(full_name, 120)) errors.push('Full name must be 120 characters or fewer.');
  if (password && exceedsMax(password, 128)) errors.push('Password must be 128 characters or fewer.');
  // AI SECURITY: SEC-06 - Enforce valid role values and prevent admin self-demotion or self-deactivation
  if (!STAFF_ROLES.includes(updatedRole)) {
    errors.push('Invalid role.');
  }
  if (isSelf) {
    if (updatedRole !== t.role || updatedRole !== 'admin') {
      errors.push('You cannot change your own role.');
    }
    if (active !== 1) {
      errors.push('You cannot deactivate your own account.');
    }
  }
  // AI SECURITY: SEC-06 - Enforce password strength policy when resetting password
  if (password) {
    const pwErr = validatePasswordPolicy(password);
    if (pwErr) errors.push(pwErr);
  }
  if (errors.length) {
    return res.status(400).render('admin/user_form', {
      title: 'Edit account',
      target: { ...t, full_name: updatedName, role: updatedRole, active },
      errors,
      action: `/admin/users/${t.id}`,
      roles: STAFF_ROLES,
    });
  }

  db.prepare('UPDATE users SET full_name = ?, role = ?, active = ? WHERE id = ?').run(updatedName, updatedRole, active, t.id);
  if (password) db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(await bcrypt.hash(password, cfg.bcryptCost), t.id);
  // Describe administrative account changes without exposing a supplied password.
  logAudit(req.user, 'admin.user_updated', 'user', t.id, `Updated ${t.username}: name ${t.full_name} to ${updatedName}, role ${t.role} to ${updatedRole}, status ${t.active ? 'active' : 'disabled'} to ${active ? 'active' : 'disabled'}${password ? ', password reset' : ''}.`);
  req.session.flash = { type: 'ok', msg: 'Account updated.' };
  res.redirect('/admin/users');
});

router.post('/users/:id/delete', (req, res) => {
  // AI SECURITY: SEC-06 - Prevent admin from deleting their own active session account
  if (Number(req.params.id) === Number(req.user.id)) {
    return res.status(400).render('error', { title: 'Bad request', message: 'You cannot delete your own account.' });
  }
  const target = db.prepare('SELECT username, full_name, role FROM users WHERE id = ?').get(req.params.id);
  if (!target) return res.status(404).render('error', { title: 'Not found', message: 'User not found.' });
  // Save the target identity in the audit details before removing the account.
  logAudit(req.user, 'admin.user_deleted', 'user', req.params.id, `Deleted ${target.role} account ${target.username} (${target.full_name}).`);
  db.prepare('DELETE FROM users WHERE id = ?').run(req.params.id);
  req.session.flash = { type: 'ok', msg: 'Account deleted.' };
  res.redirect('/admin/users');
});

module.exports = router;