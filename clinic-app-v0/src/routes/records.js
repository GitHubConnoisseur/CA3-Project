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

router.get('/records/:id', (req, res) => {
  const rec = db.prepare('SELECT r.*, u.full_name AS doctor_name FROM records r JOIN users u ON u.id = r.doctor_id WHERE r.id = ?').get(req.params.id);
  if (!rec) return notFound(res);
  res.render('records/show', { title: 'Clinical record', record: rec, patient: patientOf(rec.patient_id), canEdit: req.user.role === 'doctor' });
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
