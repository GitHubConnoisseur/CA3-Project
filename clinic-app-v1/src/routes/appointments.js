const express = require('express');
const db = require('../db');
const logAudit = require('../audit');
const { requireLogin, requireRole } = require('../middleware/auth');
const { appointmentsFor, patientIdFor } = require('../queries');

const router = express.Router();
router.use(requireLogin, requireRole('receptionist', 'doctor', 'patient'));

// AI SECURITY: SEC-05 - Allowed appointment statuses and field length helper
const ALLOWED_STATUSES = ['scheduled', 'completed', 'cancelled'];

function exceedsMax(val, max) {
  return typeof val === 'string' && val.length > max;
}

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
  const errors = [];
  if (!pid || !doctor_id || !starts_at || !reason) errors.push('All fields are required.');
  // AI SECURITY: SEC-05 - Enforce max lengths on booking fields
  if (exceedsMax(starts_at, 40)) errors.push('Date and time is too long.');
  if (exceedsMax(reason, 300)) errors.push('Reason must be 300 characters or fewer.');
  if (errors.length) {
    return res.status(400).render('appointments/form', { title: 'Book appointment', appt: req.body, errors, action: '/appointments', ...formCtx(req) });
  }
  const result = db.prepare('INSERT INTO appointments (patient_id, doctor_id, starts_at, reason, created_by) VALUES (?, ?, ?, ?, ?)')
    .run(pid, doctor_id, starts_at, reason, req.user.id);
  // Describe booking context without copying potentially sensitive appointment reasons.
  logAudit(req.user, 'appointment.created', 'appointment', result.lastInsertRowid, `Booked for patient ${pid} with doctor ${doctor_id} at ${starts_at}.`);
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
  const appointment = db.prepare('SELECT status FROM appointments WHERE id = ?').get(req.params.id);
  if (!appointment) return res.status(404).render('error', { title: 'Not found', message: 'Appointment not found.' });
  db.prepare('UPDATE appointments SET status = ? WHERE id = ?').run(req.body.status, req.params.id);
  // Record who changed the appointment and the before/after status.
  logAudit(req.user, 'appointment.status_changed', 'appointment', req.params.id, `Status changed from ${appointment.status} to ${req.body.status}.`);
  req.session.flash = { type: 'ok', msg: `Appointment ${req.body.status}.` };
  res.redirect('/appointments');
});
*/

// AI SECURITY: Enforce BOLA / IDOR protection on appointment status update endpoint
router.post('/:id/status', (req, res) => {
  const status = req.body.status;
  // AI SECURITY: SEC-05 - Reject disallowed status values with HTTP 400
  if (!ALLOWED_STATUSES.includes(status)) {
    return res.status(400).render('error', { title: 'Bad request', message: 'Invalid appointment status.' });
  }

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

  db.prepare('UPDATE appointments SET status = ? WHERE id = ?').run(status, req.params.id);
  // Record who changed the appointment and the before/after status.
  logAudit(req.user, 'appointment.status_changed', 'appointment', req.params.id, `Status changed from ${appt.status} to ${status}.`);
  req.session.flash = { type: 'ok', msg: `Appointment ${status}.` };
  res.redirect('/appointments');
});

router.post('/:id', requireRole('receptionist'), (req, res) => {
  const { doctor_id, starts_at, reason } = req.body;
  const errors = [];
  if (!doctor_id || !starts_at || !reason) errors.push('All fields are required.');
  // AI SECURITY: SEC-05 - Enforce max lengths on appointment reschedule
  if (exceedsMax(starts_at, 40)) errors.push('Date and time is too long.');
  if (exceedsMax(reason, 300)) errors.push('Reason must be 300 characters or fewer.');
  if (errors.length) {
    return res.status(400).render('appointments/form', { title: 'Reschedule appointment', appt: { ...req.body, id: req.params.id }, errors, action: `/appointments/${req.params.id}`, ...formCtx(req) });
  }
  const appointment = db.prepare('SELECT id FROM appointments WHERE id = ?').get(req.params.id);
  if (!appointment) return res.status(404).render('error', { title: 'Not found', message: 'Appointment not found.' });
  db.prepare('UPDATE appointments SET doctor_id = ?, starts_at = ?, reason = ? WHERE id = ?').run(doctor_id, starts_at, reason, req.params.id);
  // Log appointment rescheduling without recording the clinical reason text.
  logAudit(req.user, 'appointment.updated', 'appointment', req.params.id, `Rescheduled with doctor ${doctor_id} at ${starts_at}.`);
  req.session.flash = { type: 'ok', msg: 'Appointment updated.' };
  res.redirect('/appointments');
});

module.exports = router;