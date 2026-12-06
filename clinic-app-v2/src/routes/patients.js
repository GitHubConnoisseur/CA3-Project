const express = require('express');
const db = require('../db');
const logAudit = require('../audit');
const { requireLogin, requireRole } = require('../middleware/auth');

const router = express.Router();
router.use(requireLogin);

const notFound = res => res.status(404).render('error', { title: 'Not found', message: 'Patient not found.' });

// AI SECURITY: SEC-05 - Validate patient date format, email format, and field lengths
function isValidIsoDate(val) {
  if (typeof val !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(val)) return false;
  const [y, m, d] = val.split('-').map(Number);
  const dt = new Date(Date.UTC(y, m - 1, d));
  return dt.getUTCFullYear() === y && dt.getUTCMonth() === m - 1 && dt.getUTCDate() === d;
}

function isValidEmail(val) {
  return typeof val === 'string' && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(val);
}

function exceedsMax(val, max) {
  return typeof val === 'string' && val.length > max;
}

function validatePatientInput({ first_name, last_name, dob, phone, email, address }) {
  const errors = [];
  if (!first_name || !last_name || !dob) {
    errors.push('First name, last name and date of birth are required.');
  }
  if (exceedsMax(first_name, 60)) errors.push('First name must be 60 characters or fewer.');
  if (exceedsMax(last_name, 60)) errors.push('Last name must be 60 characters or fewer.');
  if (dob && !isValidIsoDate(dob)) errors.push('Date of birth must be a valid date (YYYY-MM-DD).');
  if (phone && exceedsMax(phone, 30)) errors.push('Phone number must be 30 characters or fewer.');
  if (email) {
    if (exceedsMax(email, 120)) errors.push('Email must be 120 characters or fewer.');
    if (!isValidEmail(email)) errors.push('Email must be a valid email address.');
  }
  if (address && exceedsMax(address, 250)) errors.push('Address must be 250 characters or fewer.');
  return errors;
}

router.get('/', requireRole('admin', 'receptionist', 'doctor'), (req, res) => {
  const q = req.query.q || '';
  const like = '%' + q + '%';
  const patients = db.prepare('SELECT * FROM patients WHERE first_name LIKE ? OR last_name LIKE ? ORDER BY last_name, first_name').all(like, like);
  res.render('patients/list', { title: 'Patients', patients, q });
});

router.get('/new', requireRole('receptionist'), (req, res) =>
  res.render('patients/form', { title: 'New patient', patient: {}, errors: [], action: '/patients' }));

router.post('/', requireRole('receptionist'), (req, res) => {
  const { first_name, last_name, dob, phone, email, address } = req.body;
  // AI SECURITY: SEC-05 - Return HTTP 400 when patient input fails validation
  const errors = validatePatientInput(req.body);
  if (errors.length) {
    return res.status(400).render('patients/form', { title: 'New patient', patient: req.body, errors, action: '/patients' });
  }
  const r = db.prepare('INSERT INTO patients (first_name, last_name, dob, phone, email, address) VALUES (?, ?, ?, ?, ?, ?)')
    .run(first_name, last_name, dob, phone || null, email || null, address || null);
  req.session.flash = { type: 'ok', msg: 'Patient created.' };
  res.redirect('/patients/' + r.lastInsertRowid);
});

/* v0 Basline implementaiton 
router.get('/:id', (req, res) => {
  const p = db.prepare('SELECT * FROM patients WHERE id = ?').get(req.params.id);
  if (!p) return notFound(res);
  const appointments = db.prepare('SELECT a.*, u.full_name AS doctor_name FROM appointments a JOIN users u ON u.id = a.doctor_id WHERE a.patient_id = ? ORDER BY a.starts_at DESC').all(p.id);
  const records = db.prepare('SELECT r.*, u.full_name AS doctor_name FROM records r JOIN users u ON u.id = r.doctor_id WHERE r.patient_id = ? ORDER BY r.created_at DESC').all(p.id);
  res.render('patients/show', { title: `${p.first_name} ${p.last_name}`, patient: p, appointments, records, access: 'clinical' });
});
*/

// AI SECURITY: Enforce BOLA / IDOR protection on patient profile endpoints
router.get('/:id', (req, res) => {
  const p = db.prepare('SELECT * FROM patients WHERE id = ?').get(req.params.id);
  if (!p) return notFound(res);

  // AI SECURITY: Enforce BOLA / IDOR ownership and role authorization (SEC-03)
  const isDoctorOrStaff = req.user.role === 'doctor' || req.user.role === 'receptionist' || req.user.role === 'admin';
  const isOwner = p.user_id === req.user.id || p.id === req.user.id;

  if (!isDoctorOrStaff && !isOwner) {
    console.warn(`[SECURITY ALERT] BOLA attempt blocked: User ${req.user.id} (${req.user.role}) attempted to view Patient Profile ${req.params.id}`);
    return res.status(403).render('error', {
      title: 'Access Denied',
      message: 'You do not have permission to view this patient profile.'
    });
  }

  const appointments = db.prepare('SELECT a.*, u.full_name AS doctor_name FROM appointments a JOIN users u ON u.id = a.doctor_id WHERE a.patient_id = ?').all(p.id);
  const records = db.prepare('SELECT r.*, u.full_name AS doctor_name FROM records r JOIN users u ON u.id = r.doctor_id WHERE r.patient_id = ?').all(p.id);
  res.render('patients/show', { title: `${p.first_name} ${p.last_name}`, patient: p, appointments, records, access: 'clinical' });
});

router.get('/:id/edit', requireRole('receptionist'), (req, res) => {
  const p = db.prepare('SELECT * FROM patients WHERE id = ?').get(req.params.id);
  if (!p) return notFound(res);
  res.render('patients/form', { title: 'Edit patient', patient: p, errors: [], action: `/patients/${p.id}` });
});

router.post('/:id', requireRole('receptionist'), (req, res) => {
  const { first_name, last_name, dob, phone, email, address } = req.body;
  // AI SECURITY: SEC-05 - Return HTTP 400 when patient update fails validation
  const errors = validatePatientInput(req.body);
  if (errors.length) {
    return res.status(400).render('patients/form', { title: 'Edit patient', patient: { ...req.body, id: req.params.id }, errors, action: `/patients/${req.params.id}` });
  }
  db.prepare('UPDATE patients SET first_name = ?, last_name = ?, dob = ?, phone = ?, email = ?, address = ? WHERE id = ?')
    .run(first_name, last_name, dob, phone || null, email || null, address || null, req.params.id);
  req.session.flash = { type: 'ok', msg: 'Patient updated.' };
  res.redirect('/patients/' + req.params.id);
});

router.post('/:id/delete', requireRole('admin'), (req, res) => {
  const p = db.prepare('SELECT * FROM patients WHERE id = ?').get(req.params.id);
  if (!p) return notFound(res);
  // Preserve the admin action and target before cascading patient data is removed.
  logAudit(req.user, 'admin.patient_deleted', 'patient', p.id, `Deleted patient ${p.first_name} ${p.last_name}.`);
  db.prepare('DELETE FROM patients WHERE id = ?').run(p.id);
  if (p.user_id) db.prepare('DELETE FROM users WHERE id = ?').run(p.user_id);
  req.session.flash = { type: 'ok', msg: 'Patient deleted.' };
  res.redirect('/patients');
});

module.exports = router;