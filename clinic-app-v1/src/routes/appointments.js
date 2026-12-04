const express = require('express');
const db = require('../db');
const { requireLogin, requireRole } = require('../middleware/auth');
const { appointmentsFor, patientIdFor } = require('../queries');

const router = express.Router();
router.use(requireLogin, requireRole('receptionist', 'doctor', 'patient'));

const formCtx = req => ({
  doctors: db.prepare("SELECT id, full_name FROM users WHERE role = 'doctor' AND active = 1 ORDER BY full_name").all(),
  patients: req.user.role === 'receptionist' ? db.prepare('SELECT id, first_name, last_name FROM patients ORDER BY last_name, first_name').all() : [],
});

router.get('/', (req, res) => res.render('appointments/list', { title: 'Appointments', appointments: appointmentsFor(req.user) }));

router.get('/new', requireRole('receptionist', 'patient'), (req, res) =>
  res.render('appointments/form', { title: 'Book appointment', appt: {}, errors: [], action: '/appointments', ...formCtx(req) }));

router.post('/', requireRole('receptionist', 'patient'), (req, res) => {
  const { patient_id, doctor_id, starts_at, reason } = req.body;
  const pid = req.user.role === 'patient' ? patientIdFor(req.user) : patient_id;
  if (!pid || !doctor_id || !starts_at || !reason) {
    return res.status(400).render('appointments/form', { title: 'Book appointment', appt: req.body, errors: ['All fields are required.'], action: '/appointments', ...formCtx(req) });
  }
  db.prepare('INSERT INTO appointments (patient_id, doctor_id, starts_at, reason, created_by) VALUES (?, ?, ?, ?, ?)')
    .run(pid, doctor_id, starts_at, reason, req.user.id);
  req.session.flash = { type: 'ok', msg: 'Appointment booked.' };
  res.redirect('/appointments');
});

router.get('/:id/edit', requireRole('receptionist'), (req, res) => {
  const a = db.prepare('SELECT * FROM appointments WHERE id = ?').get(req.params.id);
  if (!a) return res.status(404).render('error', { title: 'Not found', message: 'Appointment not found.' });
  res.render('appointments/form', { title: 'Reschedule appointment', appt: a, errors: [], action: `/appointments/${a.id}`, ...formCtx(req) });
});

/* v0 Baseline implementation
router.post('/:id/status', (req, res) => {
  db.prepare('UPDATE appointments SET status = ? WHERE id = ?').run(req.body.status, req.params.id);
  req.session.flash = { type: 'ok', msg: `Appointment ${req.body.status}.` };
  res.redirect('/appointments');
});
*/

// AI SECURITY: Enforce BOLA / IDOR protection on appointment status update endpoint
router.post('/:id/status', (req, res) => {
  const appt = db.prepare('SELECT * FROM appointments WHERE id = ?').get(req.params.id);
  if (!appt) return res.status(404).render('error', { title: 'Not Found', message: 'Appointment not found.' });

  // AI SECURITY: Enforce BOLA / IDOR ownership and role authorization (SEC-03)
  const isDoctorOrStaff = req.user.role === 'doctor' || req.user.role === 'receptionist' || req.user.role === 'admin';
  const patientRecord = db.prepare('SELECT id FROM patients WHERE user_id = ?').get(req.user.id);
  const isOwner = patientRecord && patientRecord.id === appt.patient_id;

  if (!isDoctorOrStaff && !isOwner) {
    console.warn(`[SECURITY ALERT] BOLA attempt blocked: User ${req.user.id} (${req.user.role}) attempted status update on Appointment ${req.params.id}`);
    return res.status(403).render('error', {
      title: 'Access Denied',
      message: 'You do not have permission to modify this appointment.'
    });
  }

  db.prepare('UPDATE appointments SET status = ? WHERE id = ?').run(req.body.status, req.params.id);
  req.session.flash = { type: 'ok', msg: `Appointment ${req.body.status}.` };
  res.redirect('/appointments');
});

router.post('/:id', requireRole('receptionist'), (req, res) => {
  const { doctor_id, starts_at, reason } = req.body;
  db.prepare('UPDATE appointments SET doctor_id = ?, starts_at = ?, reason = ? WHERE id = ?').run(doctor_id, starts_at, reason, req.params.id);
  req.session.flash = { type: 'ok', msg: 'Appointment updated.' };
  res.redirect('/appointments');
});

module.exports = router;
