const express = require('express');
const db = require('../db');
const { requireLogin, requireRole } = require('../middleware/auth');

const router = express.Router();
router.use(requireLogin);

const patientOf = id => db.prepare('SELECT id, first_name, last_name FROM patients WHERE id = ?').get(id);
const notFound = res => res.status(404).render('error', { title: 'Not found', message: 'Not found.' });

router.get('/patients/:pid/records/new', requireRole('doctor'), (req, res) => {
  const p = patientOf(req.params.pid);
  if (!p) return notFound(res);
  res.render('records/form', { title: 'New clinical record', patient: p, record: {}, errors: [], action: `/patients/${p.id}/records` });
});

router.post('/patients/:pid/records', requireRole('doctor'), (req, res) => {
  const p = patientOf(req.params.pid);
  if (!p) return notFound(res);
  const { diagnosis, notes } = req.body;
  if (!diagnosis || !notes) {
    return res.status(400).render('records/form', { title: 'New clinical record', patient: p, record: req.body, errors: ['Diagnosis and notes are required.'], action: `/patients/${p.id}/records` });
  }
  const r = db.prepare('INSERT INTO records (patient_id, doctor_id, diagnosis, notes) VALUES (?, ?, ?, ?)').run(p.id, req.user.id, diagnosis, notes);
  req.session.flash = { type: 'ok', msg: 'Record saved.' };
  res.redirect('/records/' + r.lastInsertRowid);
});

/* v0 Baseline implementation
router.get('/records/:id', (req, res) => {
  const rec = db.prepare('SELECT r.*, u.full_name AS doctor_name FROM records r JOIN users u ON u.id = r.doctor_id WHERE r.id = ?').get(req.params.id);
  if (!rec) return notFound(res);
  res.render('records/show', { title: 'Clinical record', record: rec, patient: patientOf(rec.patient_id), canEdit: req.user.role === 'doctor' });
});
*/

// AI SECURITY: Enforce Broken Object Level Authorization (BOLA) control
router.get('/records/:id', (req, res) => {
    const rec = db.prepare('SELECT r.*, u.full_name AS doctor_name FROM records r JOIN users u ON u.id = r.doctor_id WHERE r.id = ?').get(req.params.id);
    if (!rec) return notFound(res);

    // AI SECURITY: Enforce BOLA / IDOR ownership and role authorization (SEC-03)
    const isDoctorOrStaff = req.user.role === 'doctor' || req.user.role === 'receptionist' || req.user.role === 'admin';
    const patientRecord = db.prepare('SELECT id FROM patients WHERE user_id = ?').get(req.user.id);
    const isOwner = patientRecord && patientRecord.id === rec.patient_id;

    if (!isDoctorOrStaff && !isOwner) {
        console.warn(`[SECURITY ALERT] BOLA attempt blocked: User ${req.user.id} (${req.user.role}) attempted to view Record ${req.params.id}`);
        return res.status(403).render('error', {
            title: 'Access Denied',
            message: 'You do not have permission to view this clinical record.'
        });
    }

    res.render('records/show', {
        title: 'Clinical record',
        record: rec,
        patient: patientOf(rec.patient_id),
        canEdit: req.user.role === 'doctor'
    });
});

router.get('/records/:id/edit', requireRole('doctor'), (req, res) => {
  const rec = db.prepare('SELECT * FROM records WHERE id = ?').get(req.params.id);
  if (!rec) return notFound(res);
  res.render('records/form', { title: 'Edit clinical record', patient: patientOf(rec.patient_id), record: rec, errors: [], action: `/records/${rec.id}` });
});

router.post('/records/:id', requireRole('doctor'), (req, res) => {
  const { diagnosis, notes } = req.body;
  db.prepare("UPDATE records SET diagnosis = ?, notes = ?, updated_at = datetime('now') WHERE id = ?").run(diagnosis, notes, req.params.id);
  req.session.flash = { type: 'ok', msg: 'Record updated.' };
  res.redirect('/records/' + req.params.id);
});

router.post('/records/:id/delete', requireRole('doctor'), (req, res) => {
  const rec = db.prepare('SELECT * FROM records WHERE id = ?').get(req.params.id);
  if (!rec) return notFound(res);
  db.prepare('DELETE FROM records WHERE id = ?').run(rec.id);
  req.session.flash = { type: 'ok', msg: 'Record deleted.' };
  res.redirect('/patients/' + rec.patient_id);
});

module.exports = router;
