const db = require('./db');

function patientIdFor(user) {
  const r = db.prepare('SELECT id FROM patients WHERE user_id = ?').get(user.id);
  return r ? r.id : null;
}

function nowLocal() {
  const d = new Date();
  return new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
}

// Appointments visible on the list pages: doctors see their own, patients see their own, reception sees all.
function appointmentsFor(user, { upcoming = false, limit = 200 } = {}) {
  const where = [];
  const params = [];
  if (user.role === 'doctor') { where.push('a.doctor_id = ?'); params.push(user.id); }
  else if (user.role === 'patient') { where.push('a.patient_id = ?'); params.push(patientIdFor(user) || -1); }
  else if (user.role !== 'receptionist') return [];
  if (upcoming) { where.push("a.status = 'scheduled' AND a.starts_at >= ?"); params.push(nowLocal()); }
  const sql = `SELECT a.*, p.first_name || ' ' || p.last_name AS patient_name, u.full_name AS doctor_name
               FROM appointments a
               JOIN patients p ON p.id = a.patient_id
               JOIN users u ON u.id = a.doctor_id
               ${where.length ? 'WHERE ' + where.join(' AND ') : ''}
               ORDER BY a.starts_at ${upcoming ? 'ASC' : 'DESC'} LIMIT ?`;
  return db.prepare(sql).all(...params, limit);
}

module.exports = { appointmentsFor, patientIdFor };
