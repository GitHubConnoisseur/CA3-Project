// Demo data (fictional people). Does nothing if the database already has users.
const bcrypt = require('bcryptjs');
const cfg = require('./config');

const DEMO = {
  admin: 'Admin-Demo-2026!', doctor: 'Doctor-Demo-2026!', reception: 'Reception-Demo-2026!', patient: 'Patient-Demo-2026!',
};

function inDays(n, hh = 9, mm = 0) {
  const d = new Date(Date.now() + n * 86400000);
  const p = x => String(x).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(hh)}:${p(mm)}`;
}

function seed(db) {
  if (db.prepare('SELECT COUNT(*) AS n FROM users').get().n > 0) return false;
  const h = pw => bcrypt.hashSync(pw, cfg.bcryptCost);
  const user = db.prepare('INSERT INTO users (username, password_hash, role, full_name) VALUES (?, ?, ?, ?)');
  const patient = db.prepare('INSERT INTO patients (user_id, first_name, last_name, dob, phone, email, address) VALUES (?, ?, ?, ?, ?, ?, ?)');
  const appt = db.prepare('INSERT INTO appointments (patient_id, doctor_id, starts_at, reason, status, created_by) VALUES (?, ?, ?, ?, ?, ?)');
  const rec = db.prepare('INSERT INTO records (patient_id, doctor_id, diagnosis, notes) VALUES (?, ?, ?, ?)');

  db.transaction(() => {
    const admin = user.run('admin', h(DEMO.admin), 'admin', 'Sam Admin').lastInsertRowid;
    const murphy = user.run('dr.murphy', h(DEMO.doctor), 'doctor', 'Dr Aoife Murphy').lastInsertRowid;
    const okafor = user.run('dr.okafor', h(DEMO.doctor), 'doctor', 'Dr Chidi Okafor').lastInsertRowid;
    const recep = user.run('reception', h(DEMO.reception), 'receptionist', 'Niamh Byrne').lastInsertRowid;
    const u1 = user.run('patient1', h(DEMO.patient), 'patient', 'Liam Walsh').lastInsertRowid;
    const u2 = user.run('patient2', h(DEMO.patient), 'patient', 'Sofia Rossi').lastInsertRowid;

    const liam = patient.run(u1, 'Liam', 'Walsh', '1991-04-12', '087 123 4567', 'liam.walsh@example.test', '12 Elm Road, Dublin').lastInsertRowid;
    const sofia = patient.run(u2, 'Sofia', 'Rossi', '1984-09-30', '086 765 4321', 'sofia.rossi@example.test', '4 Harbour View, Cork').lastInsertRowid;
    const tomas = patient.run(null, 'Tomás', 'Kelly', '1975-01-22', '085 555 0101', null, '9 Mill Lane, Galway').lastInsertRowid;

    appt.run(liam, murphy, inDays(-30), 'Persistent cough', 'completed', recep);
    appt.run(liam, okafor, inDays(-10), 'Follow-up bloods', 'completed', recep);
    appt.run(liam, murphy, inDays(3), 'Review of results', 'scheduled', recep);
    appt.run(sofia, okafor, inDays(5, 11, 30), 'Annual check-up', 'scheduled', recep);
    appt.run(tomas, murphy, inDays(7, 14, 0), 'Back pain', 'scheduled', recep);

    rec.run(liam, murphy, 'Acute bronchitis', 'Productive cough for 10 days. Chest clear on auscultation. Advised rest and fluids; review if no improvement.');
    rec.run(sofia, okafor, 'Hypertension, well controlled', 'BP 128/82. Continue current regimen. Repeat bloods in 6 months.');
    rec.run(liam, okafor, 'Mild iron deficiency', 'Ferritin low-normal. Dietary advice given; recheck in 3 months.');
    void admin;
  })();
  return true;
}

module.exports = { seed, DEMO };

if (require.main === module) {
  const db = require('./db');
  console.log(seed(db) ? 'Demo data created. See README for demo credentials.' : 'Database already has users; nothing changed.');
}
