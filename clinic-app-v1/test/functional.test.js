// Functional tests: prove the application WORKS. (Security tests live in test/security/ in later versions.)
process.env.NODE_ENV = 'test';
process.env.DB_PATH = require('path').join(require('os').tmpdir(), `clinic-v0-${process.pid}-${Date.now()}.db`);

const test = require('node:test');
const assert = require('node:assert/strict');
const db = require('../src/db');
const { seed, DEMO } = require('../src/seed');
seed(db);
const app = require('../src/server');

let server, base;
test.before(() => new Promise(r => { server = app.listen(0, '127.0.0.1', () => { base = `http://127.0.0.1:${server.address().port}`; r(); }); }));
test.after(() => { server.close(); db.close(); });

class Client {
  constructor() { this.jar = {}; this.csrfToken = null; }
  async req(method, path, body) {
    const headers = {};
    const cookie = Object.entries(this.jar).map(([k, v]) => `${k}=${v}`).join('; ');
    if (cookie) headers.cookie = cookie;
    let payload;
    if (body) { headers['content-type'] = 'application/x-www-form-urlencoded'; payload = new URLSearchParams(body).toString(); }
    const r = await fetch(base + path, { method, headers, body: payload, redirect: 'manual' });
    for (const c of r.headers.getSetCookie()) { const [kv] = c.split(';'); const i = kv.indexOf('='); this.jar[kv.slice(0, i)] = kv.slice(i + 1); }
    const text = await r.text();
    const csrf = text.match(/name="_csrf" value="([a-f0-9]{64})"/);
    if (csrf) this.csrfToken = csrf[1];
    return { status: r.status, text, location: r.headers.get('location') };
  }
  get(p) { return this.req('GET', p); }
  post(p, b = {}) { return this.req('POST', p, { ...b, _csrf: this.csrfToken || '' }); }
}
const login = async (u, p) => { const c = new Client(); await c.get('/login'); const r = await c.post('/login', { username: u, password: p }); assert.equal(r.status, 302, `login ${u}`); return c; };
const id = (sql, ...a) => db.prepare(sql).get(...a).id;
const future = days => new Date(Date.now() + days * 86400000).toISOString().slice(0, 10) + 'T10:00';

test('anonymous users are redirected to login', async () => {
  const r = await new Client().get('/patients');
  assert.equal(r.status, 302); assert.equal(r.location, '/login');
});

test('every role can log in and see the dashboard', async () => {
  for (const [u, p] of [['admin', DEMO.admin], ['dr.murphy', DEMO.doctor], ['reception', DEMO.reception], ['patient1', DEMO.patient]]) {
    const c = await login(u, p);
    assert.equal((await c.get('/')).status, 200, u);
  }
});

test('wrong password is rejected', async () => {
  const c = new Client();
  await c.get('/login');
  const r = await c.post('/login', { username: 'admin', password: 'wrong' });
  assert.equal(r.status, 401);
  const unknown = await c.post('/login', { username: 'missing-user', password: 'another-wrong-password' });
  assert.equal(unknown.status, 401);

  const failed = db.prepare("SELECT * FROM audit_logs WHERE action = 'auth.login_failed'").all();
  assert.ok(failed.some(log => log.actor_username === 'admin' && log.actor_role === 'unverified' && log.details.includes('password did not match')));
  assert.ok(failed.some(log => log.actor_username === 'missing-user' && log.details.includes('no account matched')));
  assert.ok(failed.every(log => !log.details.includes('wrong')));
});

test('POST requests without a matching CSRF token are rejected', async () => {
  const c = new Client();
  await c.get('/register');
  const payload = { username: 'csrf-test', password: 'a-test-password', confirm: 'a-test-password', first_name: 'CSRF', last_name: 'Test', dob: '2000-02-02' };

  const missing = await c.req('POST', '/register', payload);
  assert.equal(missing.status, 403);
  const other = new Client();
  await other.get('/register');
  const crossSession = await other.req('POST', '/register', { ...payload, _csrf: c.csrfToken });
  assert.equal(crossSession.status, 403);
  assert.equal(db.prepare("SELECT 1 FROM users WHERE username = 'csrf-test'").get(), undefined);
});

test('receptionist: patient CRUD (create, read, update) and appointment booking', async () => {
  const rc = await login('reception', DEMO.reception);
  const created = await rc.post('/patients', { first_name: 'Test', last_name: 'Person', dob: '1990-01-01' });
  assert.equal(created.status, 302);
  assert.equal((await rc.get(created.location)).status, 200);
  assert.equal((await rc.post(created.location, { first_name: 'Tess', last_name: 'Person', dob: '1990-01-01', phone: '081 000 0000' })).status, 302);
  assert.equal(db.prepare('SELECT first_name FROM patients WHERE last_name = ?').get('Person').first_name, 'Tess');
  const pid = id('SELECT id FROM patients WHERE last_name = ?', 'Person');
  const doc = id("SELECT id FROM users WHERE username = 'dr.murphy'");
  const b = await rc.post('/appointments', { patient_id: String(pid), doctor_id: String(doc), starts_at: future(10), reason: 'Check-up' });
  assert.equal(b.status, 302);
  assert.ok((await rc.get('/appointments')).text.includes('Check-up'));
});

test('doctor: clinical record CRUD', async () => {
  const dr = await login('dr.murphy', DEMO.doctor);
  const liam = id("SELECT id FROM patients WHERE last_name = 'Walsh'");
  const created = await dr.post(`/patients/${liam}/records`, { diagnosis: 'Test dx', notes: 'Test notes' });
  assert.equal(created.status, 302);
  assert.equal((await dr.post(created.location, { diagnosis: 'Edited dx', notes: 'Edited notes' })).status, 302);
  assert.ok((await dr.get(created.location)).text.includes('Edited dx'));
  assert.equal((await dr.post(created.location + '/delete')).status, 302);
  assert.equal((await dr.get(created.location)).status, 404);
});

test('patient: sees own details, appointments and records; can book and cancel', async () => {
  const p = await login('patient1', DEMO.patient);
  const liam = id("SELECT id FROM patients WHERE last_name = 'Walsh'");
  const page = await p.get(`/patients/${liam}`);
  assert.equal(page.status, 200); assert.ok(page.text.includes('Acute bronchitis'));
  const doc = id("SELECT id FROM users WHERE username = 'dr.okafor'");
  assert.equal((await p.post('/appointments', { doctor_id: String(doc), starts_at: future(14), reason: 'Patient booked' })).status, 302);
  const appt = id("SELECT id FROM appointments WHERE reason = 'Patient booked'");
  assert.equal((await p.post(`/appointments/${appt}/status`, { status: 'cancelled' })).status, 302);
  assert.equal(db.prepare('SELECT status FROM appointments WHERE id = ?').get(appt).status, 'cancelled');
});

test('patient self-registration creates a patient account that can log in', async () => {
  const c = new Client();
  await c.get('/register');
  const r = await c.post('/register', { username: 'newpatient', password: 'a-test-password', confirm: 'a-test-password', first_name: 'New', last_name: 'Patient', dob: '2000-02-02' });
  assert.equal(r.status, 302);
  assert.equal(db.prepare("SELECT role FROM users WHERE username = 'newpatient'").get().role, 'patient');
  await login('newpatient', 'a-test-password');
});

test('admin: user CRUD and patient deletion', async () => {
  const ad = await login('admin', DEMO.admin);
  assert.equal((await ad.post('/admin/users', { username: 'new.doc', full_name: 'New Doc', role: 'doctor', password: 'a-test-password' })).status, 302);
  const uid = id("SELECT id FROM users WHERE username = 'new.doc'");
  assert.equal((await ad.post(`/admin/users/${uid}`, { full_name: 'New Doctor', role: 'doctor', active: '1' })).status, 302);
  assert.equal(db.prepare('SELECT full_name FROM users WHERE id = ?').get(uid).full_name, 'New Doctor');
  assert.equal((await ad.post(`/admin/users/${uid}/delete`)).status, 302);
  assert.equal(db.prepare('SELECT 1 FROM users WHERE id = ?').get(uid), undefined);
  const tomas = id("SELECT id FROM patients WHERE last_name = 'Kelly'");
  assert.equal((await ad.post(`/patients/${tomas}/delete`)).status, 302);
});

test('logout ends the session', async () => {
  const c = await login('reception', DEMO.reception);
  await c.post('/logout');
  assert.equal((await c.get('/patients')).status, 302);
});

// Verify that required events are attributable and include useful, non-sensitive context.
test('audit log records authentication, bookings, account creation and staff actions', async () => {
  const admin = await login('admin', DEMO.admin);
  const page = await admin.get('/admin/logs');
  assert.equal(page.status, 200);
  assert.ok(page.text.includes('Audit log'));

  const logs = db.prepare('SELECT * FROM audit_logs').all();
  const patient = await login('patient1', DEMO.patient);
  assert.equal((await patient.get('/admin/logs')).status, 403);
  const hasEvent = (action, username) => logs.some(log => log.action === action && log.actor_username === username);
  assert.ok(hasEvent('auth.login', 'admin'));
  assert.ok(hasEvent('auth.logout', 'reception'));
  assert.ok(hasEvent('appointment.created', 'reception'));
  assert.ok(hasEvent('appointment.created', 'patient1'));
  assert.ok(hasEvent('account.created', 'newpatient'));
  assert.ok(hasEvent('account.created', 'admin'));
  assert.ok(hasEvent('admin.user_updated', 'admin'));
  assert.ok(hasEvent('admin.user_deleted', 'admin'));
  assert.ok(hasEvent('admin.patient_deleted', 'admin'));
  assert.ok(hasEvent('appointment.status_changed', 'patient1'));
  assert.ok(hasEvent('doctor.record_created', 'dr.murphy'));
  assert.ok(hasEvent('doctor.record_updated', 'dr.murphy'));
  assert.ok(hasEvent('doctor.record_deleted', 'dr.murphy'));
  assert.ok(logs.every(log => log.actor_name && log.actor_role && log.details));
  assert.equal((await new Client().get('/admin/logs')).status, 302);
});
