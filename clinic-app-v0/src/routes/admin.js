const express = require('express');
const bcrypt = require('bcryptjs');
const cfg = require('../config');
const db = require('../db');
const { requireLogin, requireRole } = require('../middleware/auth');

const STAFF_ROLES = ['admin', 'doctor', 'receptionist'];
const router = express.Router();
router.use(requireLogin, requireRole('admin'));

router.get('/users', (req, res) => {
  const users = db.prepare('SELECT id, username, full_name, role, active, created_at FROM users ORDER BY role, username').all();
  res.render('admin/users', { title: 'Users', users });
});

router.get('/users/new', (req, res) =>
  res.render('admin/user_form', { title: 'New staff account', target: {}, errors: [], action: '/admin/users', roles: STAFF_ROLES }));

router.post('/users', async (req, res) => {
  const { username, full_name, role, password } = req.body;
  if (!username || !full_name || !role || !password) {
    return res.status(400).render('admin/user_form', { title: 'New staff account', target: req.body, errors: ['All fields are required.'], action: '/admin/users', roles: STAFF_ROLES });
  }
  if (db.prepare('SELECT 1 FROM users WHERE username = ?').get(username)) {
    return res.status(400).render('admin/user_form', { title: 'New staff account', target: req.body, errors: ['Username already exists.'], action: '/admin/users', roles: STAFF_ROLES });
  }
  db.prepare('INSERT INTO users (username, password_hash, role, full_name) VALUES (?, ?, ?, ?)')
    .run(username, await bcrypt.hash(password, cfg.bcryptCost), role, full_name);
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
  const active = req.body.active === '1' ? 1 : 0;
  db.prepare('UPDATE users SET full_name = ?, role = ?, active = ? WHERE id = ?').run(full_name || t.full_name, role || t.role, active, t.id);
  if (password) db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(await bcrypt.hash(password, cfg.bcryptCost), t.id);
  req.session.flash = { type: 'ok', msg: 'Account updated.' };
  res.redirect('/admin/users');
});

router.post('/users/:id/delete', (req, res) => {
  db.prepare('DELETE FROM users WHERE id = ?').run(req.params.id);
  req.session.flash = { type: 'ok', msg: 'Account deleted.' };
  res.redirect('/admin/users');
});

module.exports = router;
