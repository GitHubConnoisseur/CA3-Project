ROLE: You are a senior application security engineer working on a
Node.js / Express 4 web application\

1.  FILES\
    These files are the only code you may rely on. If you need another
    file, say so; do not invent its contents.\
    \-\-- src/server.js \-\--\
    \`\`\`js\
    const path = require(\'path\');\
    const express = require(\'express\');\
    const session = require(\'express-session\');\
    const cfg = require(\'./config\');\
    const { requireLogin } = require(\'./middleware/auth\');\
    const { appointmentsFor, patientIdFor } = require(\'./queries\');\
    \
    const app = express();\
    app.set(\'view engine\', \'ejs\');\
    app.set(\'views\', path.join(\_\_dirname, \'..\', \'views\'));\
    \
    app.use(express.static(path.join(\_\_dirname, \'..\',
    \'public\')));\
    app.use(express.urlencoded({ extended: true }));\
    app.use(session({ secret: process.env.SESSION_SECRET \|\|
    \'clinic-secret\', resave: false, saveUninitialized: false }));\
    \
    app.use((req, res, next) =\> {\
    req.user = req.session.user \|\| null;\
    res.locals.user = req.user;\
    res.locals.flash = req.session.flash \|\| null;\
    delete req.session.flash;\
    next();\
    });\
    \
    app.get(\'/\', requireLogin, (req, res) =\> {\
    res.render(\'dashboard\', {\
    title: \'Dashboard\',\
    upcoming: appointmentsFor(req.user, { upcoming: true, limit: 5 }),\
    patientId: req.user.role === \'patient\' ? patientIdFor(req.user) :
    null,\
    });\
    });\
    app.use(\'/\', require(\'./routes/auth\'));\
    app.use(\'/patients\', require(\'./routes/patients\'));\
    app.use(\'/appointments\', require(\'./routes/appointments\'));\
    app.use(\'/\', require(\'./routes/records\'));\
    app.use(\'/admin\', require(\'./routes/admin\'));\
    \
    app.use((req, res) =\> res.status(404).render(\'error\', { title:
    \'Not found\', message: \'Page not found.\' }));\
    \
    if (require.main === module) {\
    app.listen(cfg.port, () =\> console.log(\`Meridian Clinic v0 running
    on http://localhost:\${cfg.port}\`));\
    }\
    module.exports = app;\
    \`\`\`\
    \
    \-\-- src/routes/auth.js \-\--\
    \`\`\`js\
    const express = require(\'express\');\
    const bcrypt = require(\'bcryptjs\');\
    const cfg = require(\'../config\');\
    const db = require(\'../db\');\
    const { requireLogin } = require(\'../middleware/auth\');\
    \
    const router = express.Router();\
    \
    router.get(\'/login\', (req, res) =\> {\
    if (req.session.user) return res.redirect(\'/\');\
    res.render(\'login\', { title: \'Log in\', error: null, username:
    \'\', registered: req.query.registered === \'1\' });\
    });\
    \
    router.post(\'/login\', async (req, res) =\> {\
    const { username, password } = req.body;\
    \
    // AI SECURITY: Query user and evaluate if current time is past
    locked_until\
    const u = db.prepare(\"SELECT \*, datetime(\'now\') \< locked_until
    AS is_locked FROM users WHERE username = ?\").get(username \|\|
    \'\');\
    if (!u \|\| !u.active) {\
    return res.status(401).render(\'login\', { title: \'Log in\', error:
    \'Invalid username or password.\', username: username \|\| \'\',
    registered: false });\
    }\
    \
    // AI SECURITY: Reject login immediately if account is locked\
    if (u.is_locked) {\
    return res.status(401).render(\'login\', { title: \'Log in\', error:
    \'Account is locked due to repeated failed logins. Please try again
    later.\', username: username \|\| \'\', registered: false });\
    }\
    \
    if (!(await bcrypt.compare(password \|\| \'\', u.password_hash))) {\
    // AI SECURITY: Increment failed attempts and set 15-minute lockout
    if threshold (5) is reached\
    db.prepare(\`\
    UPDATE users\
    SET failed_attempts = failed_attempts + 1,\
    locked_until = CASE WHEN failed_attempts + 1 \>= 5 THEN
    datetime(\'now\', \'+1 minutes\') ELSE locked_until END\
    WHERE id = ?\
    \`).run(u.id);\
    \
    const updated = db.prepare(\"SELECT datetime(\'now\') \<
    locked_until AS is_locked FROM users WHERE id = ?\").get(u.id);\
    const errorMsg = updated.is_locked\
    ? \'Account is locked due to repeated failed logins. Please try
    again later.\'\
    : \'Invalid username or password.\';\
    return res.status(401).render(\'login\', { title: \'Log in\', error:
    errorMsg, username: username \|\| \'\', registered: false });\
    }\
    \
    // AI SECURITY: Reset failed attempt counter and clear lockout
    timestamp upon successful login\
    db.prepare(\'UPDATE users SET failed_attempts = 0, locked_until =
    NULL WHERE id = ?\').run(u.id);\
    \
    req.session.user = { id: u.id, username: u.username, role: u.role,
    full_name: u.full_name };\
    res.redirect(\'/\');\
    });\
    \
    router.post(\'/logout\', (req, res) =\> {\
    req.session.destroy(() =\> res.redirect(\'/login\'));\
    });\
    \
    router.get(\'/register\', (req, res) =\> res.render(\'register\', {
    title: \'Register\', errors: \[\], f: {} }));\
    \
    router.post(\'/register\', async (req, res) =\> {\
    const { username, password, confirm, first_name, last_name, dob } =
    req.body;\
    const errors = \[\];\
    if (!username \|\| !password \|\| !first_name \|\| !last_name \|\|
    !dob) errors.push(\'All fields are required.\');\
    if (password !== confirm) errors.push(\'Passwords do not match.\');\
    if (!errors.length && db.prepare(\'SELECT 1 FROM users WHERE
    username = ?\').get(username)) errors.push(\'Username already
    exists.\');\
    if (errors.length) return res.status(400).render(\'register\', {
    title: \'Register\', errors, f: req.body });\
    \
    const hash = await bcrypt.hash(password, cfg.bcryptCost);\
    db.transaction(() =\> {\
    const uid = db.prepare(\"INSERT INTO users (username, password_hash,
    role, full_name) VALUES (?, ?, \'patient\', ?)\")\
    .run(username, hash, \`\${first_name}
    \${last_name}\`).lastInsertRowid;\
    db.prepare(\'INSERT INTO patients (user_id, first_name, last_name,
    dob) VALUES (?, ?, ?, ?)\').run(uid, first_name, last_name, dob);\
    })();\
    res.redirect(\'/login?registered=1\');\
    });\
    \
    router.get(\'/account/password\', requireLogin, (req, res) =\>
    res.render(\'account\', { title: \'Account\', errors: \[\] }));\
    \
    router.post(\'/account/password\', requireLogin, async (req, res)
    =\> {\
    const { current, password, confirm } = req.body;\
    const errors = \[\];\
    const row = db.prepare(\'SELECT password_hash FROM users WHERE id =
    ?\').get(req.user.id);\
    if (!(await bcrypt.compare(current \|\| \'\', row.password_hash)))
    errors.push(\'Current password is incorrect.\');\
    if (!password) errors.push(\'New password is required.\');\
    if (password !== confirm) errors.push(\'New passwords do not
    match.\');\
    if (errors.length) return res.status(400).render(\'account\', {
    title: \'Account\', errors });\
    db.prepare(\'UPDATE users SET password_hash = ? WHERE id =
    ?\').run(await bcrypt.hash(password, cfg.bcryptCost), req.user.id);\
    req.session.flash = { type: \'ok\', msg: \'Password changed.\' };\
    res.redirect(\'/\');\
    });\
    \
    module.exports = router;\
    \`\`\`\
    \
    \-\-- src/routes/patients.js \-\--\
    \`\`\`js\
    const express = require(\'express\');\
    const db = require(\'../db\');\
    const { requireLogin, requireRole } =
    require(\'../middleware/auth\');\
    \
    const router = express.Router();\
    router.use(requireLogin);\
    \
    const notFound = res =\> res.status(404).render(\'error\', { title:
    \'Not found\', message: \'Patient not found.\' });\
    \
    router.get(\'/\', requireRole(\'admin\', \'receptionist\',
    \'doctor\'), (req, res) =\> {\
    const q = req.query.q \|\| \'\';\
    const like = \'%\' + q + \'%\';\
    const patients = db.prepare(\'SELECT \* FROM patients WHERE
    first_name LIKE ? OR last_name LIKE ? ORDER BY last_name,
    first_name\').all(like, like);\
    res.render(\'patients/list\', { title: \'Patients\', patients, q
    });\
    });\
    \
    router.get(\'/new\', requireRole(\'receptionist\'), (req, res) =\>\
    res.render(\'patients/form\', { title: \'New patient\', patient: {},
    errors: \[\], action: \'/patients\' }));\
    \
    router.post(\'/\', requireRole(\'receptionist\'), (req, res) =\> {\
    const { first_name, last_name, dob, phone, email, address } =
    req.body;\
    if (!first_name \|\| !last_name \|\| !dob) {\
    return res.status(400).render(\'patients/form\', { title: \'New
    patient\', patient: req.body, errors: \[\'First name, last name and
    date of birth are required.\'\], action: \'/patients\' });\
    }\
    const r = db.prepare(\'INSERT INTO patients (first_name, last_name,
    dob, phone, email, address) VALUES (?, ?, ?, ?, ?, ?)\')\
    .run(first_name, last_name, dob, phone \|\| null, email \|\| null,
    address \|\| null);\
    req.session.flash = { type: \'ok\', msg: \'Patient created.\' };\
    res.redirect(\'/patients/\' + r.lastInsertRowid);\
    });\
    \
    router.get(\'/:id\', (req, res) =\> {\
    const p = db.prepare(\'SELECT \* FROM patients WHERE id =
    ?\').get(req.params.id);\
    if (!p) return notFound(res);\
    const appointments = db.prepare(\'SELECT a.\*, u.full_name AS
    doctor_name FROM appointments a JOIN users u ON u.id = a.doctor_id
    WHERE a.patient_id = ? ORDER BY a.starts_at DESC\').all(p.id);\
    const records = db.prepare(\'SELECT r.\*, u.full_name AS doctor_name
    FROM records r JOIN users u ON u.id = r.doctor_id WHERE r.patient_id
    = ? ORDER BY r.created_at DESC\').all(p.id);\
    res.render(\'patients/show\', { title: \`\${p.first_name}
    \${p.last_name}\`, patient: p, appointments, records, access:
    \'clinical\' });\
    });\
    \
    router.get(\'/:id/edit\', requireRole(\'receptionist\'), (req, res)
    =\> {\
    const p = db.prepare(\'SELECT \* FROM patients WHERE id =
    ?\').get(req.params.id);\
    if (!p) return notFound(res);\
    res.render(\'patients/form\', { title: \'Edit patient\', patient: p,
    errors: \[\], action: \`/patients/\${p.id}\` });\
    });\
    \
    router.post(\'/:id\', requireRole(\'receptionist\'), (req, res) =\>
    {\
    const { first_name, last_name, dob, phone, email, address } =
    req.body;\
    if (!first_name \|\| !last_name \|\| !dob) {\
    return res.status(400).render(\'patients/form\', { title: \'Edit
    patient\', patient: { \...req.body, id: req.params.id }, errors:
    \[\'First name, last name and date of birth are required.\'\],
    action: \`/patients/\${req.params.id}\` });\
    }\
    db.prepare(\'UPDATE patients SET first_name = ?, last_name = ?, dob
    = ?, phone = ?, email = ?, address = ? WHERE id = ?\')\
    .run(first_name, last_name, dob, phone \|\| null, email \|\| null,
    address \|\| null, req.params.id);\
    req.session.flash = { type: \'ok\', msg: \'Patient updated.\' };\
    res.redirect(\'/patients/\' + req.params.id);\
    });\
    \
    router.post(\'/:id/delete\', requireRole(\'admin\'), (req, res) =\>
    {\
    const p = db.prepare(\'SELECT \* FROM patients WHERE id =
    ?\').get(req.params.id);\
    if (!p) return notFound(res);\
    db.prepare(\'DELETE FROM patients WHERE id = ?\').run(p.id);\
    if (p.user_id) db.prepare(\'DELETE FROM users WHERE id =
    ?\').run(p.user_id);\
    req.session.flash = { type: \'ok\', msg: \'Patient deleted.\' };\
    res.redirect(\'/patients\');\
    });\
    \
    module.exports = router;\
    \`\`\`\
    \
    \-\-- src/routes/appointments.js \-\--\
    \`\`\`js\
    const express = require(\'express\');\
    const db = require(\'../db\');\
    const { requireLogin, requireRole } =
    require(\'../middleware/auth\');\
    const { appointmentsFor, patientIdFor } = require(\'../queries\');\
    \
    const router = express.Router();\
    router.use(requireLogin, requireRole(\'receptionist\', \'doctor\',
    \'patient\'));\
    \
    const formCtx = req =\> ({\
    doctors: db.prepare(\"SELECT id, full_name FROM users WHERE role =
    \'doctor\' AND active = 1 ORDER BY full_name\").all(),\
    patients: req.user.role === \'receptionist\' ? db.prepare(\'SELECT
    id, first_name, last_name FROM patients ORDER BY last_name,
    first_name\').all() : \[\],\
    });\
    \
    router.get(\'/\', (req, res) =\> res.render(\'appointments/list\', {
    title: \'Appointments\', appointments: appointmentsFor(req.user)
    }));\
    \
    router.get(\'/new\', requireRole(\'receptionist\', \'patient\'),
    (req, res) =\>\
    res.render(\'appointments/form\', { title: \'Book appointment\',
    appt: {}, errors: \[\], action: \'/appointments\', \...formCtx(req)
    }));\
    \
    router.post(\'/\', requireRole(\'receptionist\', \'patient\'), (req,
    res) =\> {\
    const { patient_id, doctor_id, starts_at, reason } = req.body;\
    const pid = req.user.role === \'patient\' ? patientIdFor(req.user) :
    patient_id;\
    if (!pid \|\| !doctor_id \|\| !starts_at \|\| !reason) {\
    return res.status(400).render(\'appointments/form\', { title: \'Book
    appointment\', appt: req.body, errors: \[\'All fields are
    required.\'\], action: \'/appointments\', \...formCtx(req) });\
    }\
    db.prepare(\'INSERT INTO appointments (patient_id, doctor_id,
    starts_at, reason, created_by) VALUES (?, ?, ?, ?, ?)\')\
    .run(pid, doctor_id, starts_at, reason, req.user.id);\
    req.session.flash = { type: \'ok\', msg: \'Appointment booked.\' };\
    res.redirect(\'/appointments\');\
    });\
    \
    router.get(\'/:id/edit\', requireRole(\'receptionist\'), (req, res)
    =\> {\
    const a = db.prepare(\'SELECT \* FROM appointments WHERE id =
    ?\').get(req.params.id);\
    if (!a) return res.status(404).render(\'error\', { title: \'Not
    found\', message: \'Appointment not found.\' });\
    res.render(\'appointments/form\', { title: \'Reschedule
    appointment\', appt: a, errors: \[\], action:
    \`/appointments/\${a.id}\`, \...formCtx(req) });\
    });\
    \
    router.post(\'/:id/status\', (req, res) =\> {\
    db.prepare(\'UPDATE appointments SET status = ? WHERE id =
    ?\').run(req.body.status, req.params.id);\
    req.session.flash = { type: \'ok\', msg: \`Appointment
    \${req.body.status}.\` };\
    res.redirect(\'/appointments\');\
    });\
    \
    router.post(\'/:id\', requireRole(\'receptionist\'), (req, res) =\>
    {\
    const { doctor_id, starts_at, reason } = req.body;\
    db.prepare(\'UPDATE appointments SET doctor_id = ?, starts_at = ?,
    reason = ? WHERE id = ?\').run(doctor_id, starts_at, reason,
    req.params.id);\
    req.session.flash = { type: \'ok\', msg: \'Appointment updated.\'
    };\
    res.redirect(\'/appointments\');\
    });\
    \
    module.exports = router;\
    \`\`\`\
    \
    \-\-- src/routes/records.js \-\--\
    \`\`\`js\
    const express = require(\'express\');\
    const db = require(\'../db\');\
    const { requireLogin, requireRole } =
    require(\'../middleware/auth\');\
    \
    const router = express.Router();\
    router.use(requireLogin);\
    \
    const patientOf = id =\> db.prepare(\'SELECT id, first_name,
    last_name FROM patients WHERE id = ?\').get(id);\
    const notFound = res =\> res.status(404).render(\'error\', { title:
    \'Not found\', message: \'Not found.\' });\
    \
    router.get(\'/patients/:pid/records/new\', requireRole(\'doctor\'),
    (req, res) =\> {\
    const p = patientOf(req.params.pid);\
    if (!p) return notFound(res);\
    res.render(\'records/form\', { title: \'New clinical record\',
    patient: p, record: {}, errors: \[\], action:
    \`/patients/\${p.id}/records\` });\
    });\
    \
    router.post(\'/patients/:pid/records\', requireRole(\'doctor\'),
    (req, res) =\> {\
    const p = patientOf(req.params.pid);\
    if (!p) return notFound(res);\
    const { diagnosis, notes } = req.body;\
    if (!diagnosis \|\| !notes) {\
    return res.status(400).render(\'records/form\', { title: \'New
    clinical record\', patient: p, record: req.body, errors:
    \[\'Diagnosis and notes are required.\'\], action:
    \`/patients/\${p.id}/records\` });\
    }\
    const r = db.prepare(\'INSERT INTO records (patient_id, doctor_id,
    diagnosis, notes) VALUES (?, ?, ?, ?)\').run(p.id, req.user.id,
    diagnosis, notes);\
    req.session.flash = { type: \'ok\', msg: \'Record saved.\' };\
    res.redirect(\'/records/\' + r.lastInsertRowid);\
    });\
    \
    router.get(\'/records/:id\', (req, res) =\> {\
    const rec = db.prepare(\'SELECT r.\*, u.full_name AS doctor_name
    FROM records r JOIN users u ON u.id = r.doctor_id WHERE r.id =
    ?\').get(req.params.id);\
    if (!rec) return notFound(res);\
    res.render(\'records/show\', { title: \'Clinical record\', record:
    rec, patient: patientOf(rec.patient_id), canEdit: req.user.role ===
    \'doctor\' });\
    });\
    \
    router.get(\'/records/:id/edit\', requireRole(\'doctor\'), (req,
    res) =\> {\
    const rec = db.prepare(\'SELECT \* FROM records WHERE id =
    ?\').get(req.params.id);\
    if (!rec) return notFound(res);\
    res.render(\'records/form\', { title: \'Edit clinical record\',
    patient: patientOf(rec.patient_id), record: rec, errors: \[\],
    action: \`/records/\${rec.id}\` });\
    });\
    \
    router.post(\'/records/:id\', requireRole(\'doctor\'), (req, res)
    =\> {\
    const { diagnosis, notes } = req.body;\
    db.prepare(\"UPDATE records SET diagnosis = ?, notes = ?, updated_at
    = datetime(\'now\') WHERE id = ?\").run(diagnosis, notes,
    req.params.id);\
    req.session.flash = { type: \'ok\', msg: \'Record updated.\' };\
    res.redirect(\'/records/\' + req.params.id);\
    });\
    \
    router.post(\'/records/:id/delete\', requireRole(\'doctor\'), (req,
    res) =\> {\
    const rec = db.prepare(\'SELECT \* FROM records WHERE id =
    ?\').get(req.params.id);\
    if (!rec) return notFound(res);\
    db.prepare(\'DELETE FROM records WHERE id = ?\').run(rec.id);\
    req.session.flash = { type: \'ok\', msg: \'Record deleted.\' };\
    res.redirect(\'/patients/\' + rec.patient_id);\
    });\
    \
    module.exports = router;\
    \`\`\`\
    \
    \-\-- src/routes/admin.js \-\--\
    \`\`\`js\
    const express = require(\'express\');\
    const bcrypt = require(\'bcryptjs\');\
    const cfg = require(\'../config\');\
    const db = require(\'../db\');\
    const { requireLogin, requireRole } =
    require(\'../middleware/auth\');\
    \
    const STAFF_ROLES = \[\'admin\', \'doctor\', \'receptionist\'\];\
    const router = express.Router();\
    router.use(requireLogin, requireRole(\'admin\'));\
    \
    router.get(\'/users\', (req, res) =\> {\
    const users = db.prepare(\'SELECT id, username, full_name, role,
    active, created_at FROM users ORDER BY role, username\').all();\
    res.render(\'admin/users\', { title: \'Users\', users });\
    });\
    \
    router.get(\'/users/new\', (req, res) =\>\
    res.render(\'admin/user_form\', { title: \'New staff account\',
    target: {}, errors: \[\], action: \'/admin/users\', roles:
    STAFF_ROLES }));\
    \
    router.post(\'/users\', async (req, res) =\> {\
    const { username, full_name, role, password } = req.body;\
    if (!username \|\| !full_name \|\| !role \|\| !password) {\
    return res.status(400).render(\'admin/user_form\', { title: \'New
    staff account\', target: req.body, errors: \[\'All fields are
    required.\'\], action: \'/admin/users\', roles: STAFF_ROLES });\
    }\
    if (db.prepare(\'SELECT 1 FROM users WHERE username =
    ?\').get(username)) {\
    return res.status(400).render(\'admin/user_form\', { title: \'New
    staff account\', target: req.body, errors: \[\'Username already
    exists.\'\], action: \'/admin/users\', roles: STAFF_ROLES });\
    }\
    db.prepare(\'INSERT INTO users (username, password_hash, role,
    full_name) VALUES (?, ?, ?, ?)\')\
    .run(username, await bcrypt.hash(password, cfg.bcryptCost), role,
    full_name);\
    req.session.flash = { type: \'ok\', msg: \'Account created.\' };\
    res.redirect(\'/admin/users\');\
    });\
    \
    router.get(\'/users/:id/edit\', (req, res) =\> {\
    const t = db.prepare(\'SELECT id, username, full_name, role, active
    FROM users WHERE id = ?\').get(req.params.id);\
    if (!t) return res.status(404).render(\'error\', { title: \'Not
    found\', message: \'User not found.\' });\
    res.render(\'admin/user_form\', { title: \'Edit account\', target:
    t, errors: \[\], action: \`/admin/users/\${t.id}\`, roles:
    STAFF_ROLES });\
    });\
    \
    router.post(\'/users/:id\', async (req, res) =\> {\
    const { full_name, role, password } = req.body;\
    const t = db.prepare(\'SELECT \* FROM users WHERE id =
    ?\').get(req.params.id);\
    if (!t) return res.status(404).render(\'error\', { title: \'Not
    found\', message: \'User not found.\' });\
    const active = req.body.active === \'1\' ? 1 : 0;\
    db.prepare(\'UPDATE users SET full_name = ?, role = ?, active = ?
    WHERE id = ?\').run(full_name \|\| t.full_name, role \|\| t.role,
    active, t.id);\
    if (password) db.prepare(\'UPDATE users SET password_hash = ? WHERE
    id = ?\').run(await bcrypt.hash(password, cfg.bcryptCost), t.id);\
    req.session.flash = { type: \'ok\', msg: \'Account updated.\' };\
    res.redirect(\'/admin/users\');\
    });\
    \
    router.post(\'/users/:id/delete\', (req, res) =\> {\
    db.prepare(\'DELETE FROM users WHERE id = ?\').run(req.params.id);\
    req.session.flash = { type: \'ok\', msg: \'Account deleted.\' };\
    res.redirect(\'/admin/users\');\
    });\
    \
    module.exports = router;\
    \`\`\`\
    \
    \-\-- public/app.js \-\--\
    \`\`\`js\
    // Confirmation prompts for destructive forms (\<form
    data-confirm=\"\...\"\>). No inline JS is used anywhere (strict
    CSP).\
    document.addEventListener(\'submit\', function (e) {\
    var msg = e.target && e.target.dataset && e.target.dataset.confirm;\
    if (msg && !window.confirm(msg)) e.preventDefault();\
    });\
    \`\`\`\
    \
    \-\-- views/partials/header.ejs \-\--\
    \`\`\`html\
    \<!doctype html\>\
    \<html lang=\"en\"\>\
    \<head\>\
    \<meta charset=\"utf-8\"\>\
    \<meta name=\"viewport\" content=\"width=device-width,
    initial-scale=1\"\>\
    \<title\>\<%= locals.title ? title + \' -- \' : \'\' %\>Meridian
    Clinic\</title\>\
    \<link rel=\"stylesheet\" href=\"/style.css\"\>\
    \<script src=\"/app.js\" defer\>\</script\>\
    \</head\>\
    \<body\>\
    \<header class=\"top\"\>\
    \<a class=\"brand\" href=\"/\"\>Meridian Clinic\</a\>\
    \<% if (locals.user) { %\>\
    \<nav aria-label=\"Main\"\>\
    \<a href=\"/\"\>Dashboard\</a\>\
    \<% if
    (\[\'admin\',\'receptionist\',\'doctor\'\].includes(user.role)) {
    %\>\<a href=\"/patients\"\>Patients\</a\>\<% } %\>\
    \<% if
    (\[\'receptionist\',\'doctor\',\'patient\'\].includes(user.role)) {
    %\>\<a href=\"/appointments\"\>Appointments\</a\>\<% } %\>\
    \<% if (user.role === \'admin\') { %\>\<a
    href=\"/admin/users\"\>Users\</a\>\<% } %\>\
    \<a href=\"/account/password\"\>Account\</a\>\
    \<form method=\"post\" action=\"/logout\" class=\"inline\"\>\
    \<button class=\"linklike\"\>Log out \<span
    class=\"muted-on-dark\"\>(\<%= user.username %\>, \<%= user.role
    %\>)\</span\>\</button\>\
    \</form\>\
    \</nav\>\
    \<% } %\>\
    \</header\>\
    \<main\>\
    \<% if (locals.flash) { %\>\<div class=\"flash \<%=
    locals.flash.type === \'err\' ? \'err\' : \'ok\' %\>\"
    role=\"status\"\>\<%= locals.flash.msg %\>\</div\>\<% } %\>\
    \`\`\`\
    \
    \-\-- views/partials/errors.ejs \-\--\
    \`\`\`html\
    \<% if (locals.errors && errors.length) { %\>\
    \<div class=\"flash err\" role=\"alert\"\>\<ul\>\<%
    errors.forEach(function (e) { %\>\<li\>\<%= e %\>\</li\>\<% })
    %\>\</ul\>\</div\>\
    \<% } %\>\
    \`\`\`\
    \
    \-\-- views/patients/list.ejs \-\--\
    \`\`\`html\
    \<%- include(\'../partials/header\') %\>\
    \<h1\>Patients\</h1\>\
    \<form method=\"get\" action=\"/patients\" class=\"row\"\>\
    \<input type=\"search\" name=\"q\" value=\"\<%= q %\>\"
    maxlength=\"50\" placeholder=\"Search by name\" aria-label=\"Search
    by name\"\>\
    \<button\>Search\</button\>\
    \<% if (user.role === \'receptionist\') { %\>\<a class=\"btn
    primary\" href=\"/patients/new\"\>Register patient\</a\>\<% } %\>\
    \</form\>\
    \<% if (!patients.length) { %\>\<p\>No patients found.\</p\>\<% }
    else { %\>\
    \<div class=\"scroll\"\>\<table\>\
    \<thead\>\<tr\>\<th\>Name\</th\>\<th\>Date of
    birth\</th\>\<th\>Phone\</th\>\<th\>\</th\>\</tr\>\</thead\>\
    \<tbody\>\<% patients.forEach(function (p) { %\>\
    \<tr\>\<td\>\<%= p.last_name %\>, \<%= p.first_name
    %\>\</td\>\<td\>\<%= p.dob %\>\</td\>\<td\>\<%= p.phone \|\| \'\'
    %\>\</td\>\<td\>\<a href=\"/patients/\<%= p.id
    %\>\"\>Open\</a\>\</td\>\</tr\>\
    \<% }) %\>\</tbody\>\
    \</table\>\</div\>\
    \<% } %\>\
    \<%- include(\'../partials/footer\') %\>\
    \`\`\`\
    \
    \-\-- views/patients/form.ejs \-\--\
    \`\`\`html\
    \<%- include(\'../partials/header\') %\>\
    \<section class=\"narrow\"\>\
    \<h1\>\<%= title %\>\</h1\>\
    \<%- include(\'../partials/errors\') %\>\
    \<form method=\"post\" action=\"\<%= action %\>\"\>\
    \<label\>First name \<input name=\"first_name\" value=\"\<%=
    patient.first_name \|\| \'\' %\>\" maxlength=\"60\"
    required\>\</label\>\
    \<label\>Last name \<input name=\"last_name\" value=\"\<%=
    patient.last_name \|\| \'\' %\>\" maxlength=\"60\"
    required\>\</label\>\
    \<label\>Date of birth \<input type=\"date\" name=\"dob\"
    value=\"\<%= patient.dob \|\| \'\' %\>\" required\>\</label\>\
    \<label\>Phone \<input name=\"phone\" value=\"\<%= patient.phone
    \|\| \'\' %\>\" maxlength=\"20\"\>\</label\>\
    \<label\>Email \<input type=\"email\" name=\"email\" value=\"\<%=
    patient.email \|\| \'\' %\>\" maxlength=\"255\"\>\</label\>\
    \<label\>Address \<textarea name=\"address\" maxlength=\"200\"
    rows=\"2\"\>\<%= patient.address \|\| \'\'
    %\>\</textarea\>\</label\>\
    \<button class=\"primary\"\>Save\</button\> \<a
    href=\"/patients\"\>Cancel\</a\>\
    \</form\>\
    \</section\>\
    \<%- include(\'../partials/footer\') %\>\
    \`\`\`\
    \
    \-\-- views/patients/show.ejs \-\--\
    \`\`\`html\
    \<%- include(\'../partials/header\') %\>\
    \<h1\>\<%= patient.first_name %\> \<%= patient.last_name %\>\</h1\>\
    \<div class=\"actions\"\>\
    \<% if (user.role === \'receptionist\') { %\>\<a class=\"btn\"
    href=\"/patients/\<%= patient.id %\>/edit\"\>Edit details\</a\>\<% }
    %\>\
    \<% if (user.role === \'doctor\') { %\>\<a class=\"btn primary\"
    href=\"/patients/\<%= patient.id %\>/records/new\"\>Add clinical
    record\</a\>\<% } %\>\
    \<% if (user.role === \'admin\') { %\>\
    \<form method=\"post\" action=\"/patients/\<%= patient.id
    %\>/delete\" data-confirm=\"Permanently delete this patient and all
    related appointments and records?\"\>\<button
    class=\"danger\"\>Delete patient\</button\>\
    \</form\>\
    \<% } %\>\
    \</div\>\
    \<dl class=\"facts\"\>\
    \<dt\>Date of birth\</dt\>\<dd\>\<%= patient.dob %\>\</dd\>\
    \<dt\>Phone\</dt\>\<dd\>\<%= patient.phone \|\| \'--\' %\>\</dd\>\
    \<dt\>Email\</dt\>\<dd\>\<%= patient.email \|\| \'--\' %\>\</dd\>\
    \<dt\>Address\</dt\>\<dd\>\<%= patient.address \|\| \'--\'
    %\>\</dd\>\
    \</dl\>\
    \
    \<% if (user.role !== \'admin\') { %\>\
    \<h2\>Appointments\</h2\>\
    \<% if (!appointments.length) { %\>\<p\>None.\</p\>\<% } else { %\>\
    \<div class=\"scroll\"\>\<table\>\
    \<thead\>\<tr\>\<th\>When\</th\>\<th\>Doctor\</th\>\<th\>Reason\</th\>\<th\>Status\</th\>\</tr\>\</thead\>\
    \<tbody\>\<% appointments.forEach(function (a) { %\>\
    \<tr\>\<td\>\<%= a.starts_at.replace(\'T\', \' \')
    %\>\</td\>\<td\>\<%= a.doctor_name %\>\</td\>\<td\>\<%= a.reason
    %\>\</td\>\<td\>\<span class=\"tag \<%= a.status %\>\"\>\<%=
    a.status %\>\</span\>\</td\>\</tr\>\
    \<% }) %\>\</tbody\>\
    \</table\>\</div\>\
    \<% } } %\>\
    \
    \<% if (access === \'clinical\') { %\>\
    \<h2\>Clinical records\</h2\>\
    \<% if (!records.length) { %\>\<p\>No records yet.\</p\>\<% } else {
    %\>\
    \<div class=\"scroll\"\>\<table\>\
    \<thead\>\<tr\>\<th\>Date\</th\>\<th\>Diagnosis\</th\>\<th\>Author\</th\>\<th\>\</th\>\</tr\>\</thead\>\
    \<tbody\>\<% records.forEach(function (r) { %\>\
    \<tr\>\<td\>\<%= r.created_at %\>\</td\>\<td\>\<%= r.diagnosis
    %\>\</td\>\<td\>\<%= r.doctor_name %\>\</td\>\<td\>\<a
    href=\"/records/\<%= r.id %\>\"\>Read\</a\>\</td\>\</tr\>\
    \<% }) %\>\</tbody\>\
    \</table\>\</div\>\
    \<% } } %\>\
    \<%- include(\'../partials/footer\') %\>\
    \`\`\`\
    \
    \-\-- views/appointments/form.ejs \-\--\
    \`\`\`html\
    \<%- include(\'../partials/header\') %\>\
    \<section class=\"narrow\"\>\
    \<h1\>\<%= title %\>\</h1\>\
    \<%- include(\'../partials/errors\') %\>\
    \<form method=\"post\" action=\"\<%= action %\>\"\>\
    \<% if (user.role === \'receptionist\' && !appt.id) { %\>\
    \<label\>Patient\
    \<select name=\"patient_id\" required\>\
    \<option value=\"\"\>Choose...\</option\>\
    \<% patients.forEach(function (p) { %\>\<option value=\"\<%= p.id
    %\>\" \<%= appt.patient_id === p.id ? \'selected\' : \'\' %\>\>\<%=
    p.last_name %\>, \<%= p.first_name %\>\</option\>\<% }) %\>\
    \</select\>\
    \</label\>\
    \<% } %\>\
    \<label\>Doctor\
    \<select name=\"doctor_id\" required\>\
    \<option value=\"\"\>Choose...\</option\>\
    \<% doctors.forEach(function (d) { %\>\<option value=\"\<%= d.id
    %\>\" \<%= appt.doctor_id === d.id ? \'selected\' : \'\' %\>\>\<%=
    d.full_name %\>\</option\>\<% }) %\>\
    \</select\>\
    \</label\>\
    \<label\>Date and time \<input type=\"datetime-local\"
    name=\"starts_at\" value=\"\<%= appt.starts_at \|\| \'\' %\>\"
    required\>\</label\>\
    \<label\>Reason for visit \<textarea name=\"reason\" rows=\"3\"
    maxlength=\"300\" required\>\<%= appt.reason \|\| \'\'
    %\>\</textarea\>\</label\>\
    \<button class=\"primary\"\>Save\</button\> \<a
    href=\"/appointments\"\>Cancel\</a\>\
    \</form\>\
    \</section\>\
    \<%- include(\'../partials/footer\') %\>\
    \`\`\`\
    \
    \-\-- views/appointments/list.ejs \-\--\
    \`\`\`html\
    \<%- include(\'../partials/header\') %\>\
    \<h1\>Appointments\</h1\>\
    \<div class=\"actions\"\>\<% if (user.role === \'receptionist\' \|\|
    user.role === \'patient\') { %\>\<a class=\"btn primary\"
    href=\"/appointments/new\"\>Book appointment\</a\>\<% } %\>\</div\>\
    \<% if (!appointments.length) { %\>\<p\>No appointments.\</p\>\<% }
    else { %\>\
    \<div class=\"scroll\"\>\<table\>\
    \<thead\>\<tr\>\<th\>When\</th\>\<th\>Patient\</th\>\<th\>Doctor\</th\>\<th\>Reason\</th\>\<th\>Status\</th\>\<th\>\</th\>\</tr\>\</thead\>\
    \<tbody\>\<% appointments.forEach(function (a) { %\>\
    \<tr\>\
    \<td\>\<%= a.starts_at.replace(\'T\', \' \') %\>\</td\>\<td\>\<%=
    a.patient_name %\>\</td\>\<td\>\<%= a.doctor_name
    %\>\</td\>\<td\>\<%= a.reason %\>\</td\>\
    \<td\>\<span class=\"tag \<%= a.status %\>\"\>\<%= a.status
    %\>\</span\>\</td\>\
    \<td class=\"row\"\>\
    \<% if (a.status === \'scheduled\') { %\>\
    \<% if (user.role === \'receptionist\') { %\>\<a
    href=\"/appointments/\<%= a.id %\>/edit\"\>Reschedule\</a\>\<% }
    %\>\
    \<% if (user.role === \'doctor\') { %\>\
    \<form method=\"post\" action=\"/appointments/\<%= a.id
    %\>/status\"\>\<input type=\"hidden\" name=\"status\"
    value=\"completed\"\>\<button\>Mark done\</button\>\</form\>\
    \<% } %\>\
    \<form method=\"post\" action=\"/appointments/\<%= a.id %\>/status\"
    data-confirm=\"Cancel this appointment?\"\>\<input type=\"hidden\"
    name=\"status\" value=\"cancelled\"\>\<button
    class=\"danger\"\>Cancel\</button\>\</form\>\
    \<% } %\>\
    \</td\>\
    \</tr\>\
    \<% }) %\>\</tbody\>\
    \</table\>\</div\>\
    \<% } %\>\
    \<%- include(\'../partials/footer\') %\>\
    \`\`\`\
    \
    \-\-- views/records/form.ejs \-\--\
    \`\`\`html\
    \<%- include(\'../partials/header\') %\>\
    \<section class=\"narrow wide\"\>\
    \<h1\>\<%= title %\>\</h1\>\
    \<p\>Patient: \<strong\>\<%= patient.first_name %\> \<%=
    patient.last_name %\>\</strong\>\</p\>\
    \<%- include(\'../partials/errors\') %\>\
    \<form method=\"post\" action=\"\<%= action %\>\"\>\
    \<label\>Diagnosis \<input name=\"diagnosis\" value=\"\<%=
    record.diagnosis \|\| \'\' %\>\" maxlength=\"200\"
    required\>\</label\>\
    \<label\>Clinical notes \<textarea name=\"notes\" rows=\"10\"
    maxlength=\"4000\" required\>\<%= record.notes \|\| \'\'
    %\>\</textarea\>\</label\>\
    \<button class=\"primary\"\>Save record\</button\> \<a
    href=\"/patients/\<%= patient.id %\>\"\>Cancel\</a\>\
    \</form\>\
    \</section\>\
    \<%- include(\'../partials/footer\') %\>\
    \`\`\`\
    \
    \-\-- views/records/show.ejs \-\--\
    \`\`\`html\
    \<%- include(\'../partials/header\') %\>\
    \<h1\>Clinical record\</h1\>\
    \<p\>Patient: \<a href=\"/patients/\<%= patient.id %\>\"\>\<%=
    patient.first_name %\> \<%= patient.last_name %\>\</a\>\</p\>\
    \<dl class=\"facts\"\>\
    \<dt\>Diagnosis\</dt\>\<dd\>\<%= record.diagnosis %\>\</dd\>\
    \<dt\>Author\</dt\>\<dd\>\<%= record.doctor_name %\>\</dd\>\
    \<dt\>Created\</dt\>\<dd\>\<%= record.created_at %\>\</dd\>\
    \<dt\>Last updated\</dt\>\<dd\>\<%= record.updated_at %\>\</dd\>\
    \</dl\>\
    \<h2\>Notes\</h2\>\
    \<p class=\"notes\"\>\<%= record.notes %\>\</p\>\
    \<% if (canEdit) { %\>\
    \<div class=\"actions\"\>\
    \<a class=\"btn\" href=\"/records/\<%= record.id
    %\>/edit\"\>Edit\</a\>\
    \<form method=\"post\" action=\"/records/\<%= record.id %\>/delete\"
    data-confirm=\"Delete this clinical record?\"\>\<button
    class=\"danger\"\>Delete\</button\>\
    \</form\>\
    \</div\>\
    \<% } %\>\
    \<%- include(\'../partials/footer\') %\>\
    \`\`\`\
    \
    \-\-- views/dashboard.ejs \-\--\
    \`\`\`html\
    \<%- include(\'partials/header\') %\>\
    \<h1\>Welcome, \<%= user.full_name %\>\</h1\>\
    \<p class=\"lede\"\>\
    \<% if (user.role === \'admin\') { %\>You manage staff accounts and
    can remove patients.\
    \<% } else if (user.role === \'receptionist\') { %\>You register
    patients and manage the appointment book.\
    \<% } else if (user.role === \'doctor\') { %\>You can open patient
    records and write clinical notes.\
    \<% } else { %\>You can see your own details, appointments and
    clinical records, and book or cancel appointments.\<% } %\>\
    \</p\>\
    \<div class=\"actions\"\>\
    \<% if (user.role === \'receptionist\') { %\>\<a class=\"btn\"
    href=\"/patients/new\"\>Register patient\</a\>\<a class=\"btn\"
    href=\"/appointments/new\"\>Book appointment\</a\>\<% } %\>\
    \<% if (user.role === \'patient\') { %\>\<a class=\"btn\"
    href=\"/appointments/new\"\>Book appointment\</a\>\<% if (patientId)
    { %\>\<a class=\"btn\" href=\"/patients/\<%= patientId %\>\"\>My
    record\</a\>\<% } %\>\<% } %\>\
    \<% if (user.role === \'admin\') { %\>\<a class=\"btn\"
    href=\"/admin/users/new\"\>New staff account\</a\>\<a class=\"btn\"
    href=\"/patients\"\>Patients\</a\>\<% } %\>\
    \</div\>\
    \<% if (user.role !== \'admin\') { %\>\
    \<h2\>Next appointments\</h2\>\
    \<% if (!upcoming.length) { %\>\<p\>Nothing scheduled.\</p\>\<% }
    else { %\>\
    \<div class=\"scroll\"\>\<table\>\
    \<thead\>\<tr\>\<th\>When\</th\>\<th\>Patient\</th\>\<th\>Doctor\</th\>\<th\>Reason\</th\>\</tr\>\</thead\>\
    \<tbody\>\<% upcoming.forEach(function (a) { %\>\
    \<tr\>\<td\>\<%= a.starts_at.replace(\'T\', \' \')
    %\>\</td\>\<td\>\<%= a.patient_name %\>\</td\>\<td\>\<%=
    a.doctor_name %\>\</td\>\<td\>\<%= a.reason %\>\</td\>\</tr\>\
    \<% }) %\>\</tbody\>\
    \</table\>\</div\>\
    \<% } } %\>\
    \<%- include(\'partials/footer\') %\>\
    \`\`\`\
    \
    \-\-- views/register.ejs \-\--\
    \`\`\`html\
    \<%- include(\'partials/header\') %\>\
    \<section class=\"narrow\"\>\
    \<h1\>Patient registration\</h1\>\
    \<%- include(\'partials/errors\') %\>\
    \<form method=\"post\" action=\"/register\"\>\
    \<label\>Username \<input name=\"username\" value=\"\<%= f.username
    \|\| \'\' %\>\" maxlength=\"30\" required
    autocomplete=\"username\"\>\</label\>\
    \<label\>First name \<input name=\"first_name\" value=\"\<%=
    f.first_name \|\| \'\' %\>\" maxlength=\"60\" required\>\</label\>\
    \<label\>Last name \<input name=\"last_name\" value=\"\<%=
    f.last_name \|\| \'\' %\>\" maxlength=\"60\" required\>\</label\>\
    \<label\>Date of birth \<input type=\"date\" name=\"dob\"
    value=\"\<%= f.dob \|\| \'\' %\>\" required\>\</label\>\
    \<label\>Password \<input type=\"password\" name=\"password\"
    maxlength=\"128\" required
    autocomplete=\"new-password\"\>\</label\>\
    \<label\>Confirm password \<input type=\"password\" name=\"confirm\"
    maxlength=\"128\" required
    autocomplete=\"new-password\"\>\</label\>\
    \<button class=\"primary\"\>Create account\</button\>\
    \</form\>\
    \<p\>\<a href=\"/login\"\>Back to log in\</a\>\</p\>\
    \</section\>\
    \<%- include(\'partials/footer\') %\>\
    \`\`\`\
    \
    2. SECURITY USER STORY\
    SEC-05: Input handling - Cross-Site Scripting (XSS) and Output
    sanitization / encoding\
    As a doctor or patient, I want user provided text rendered to others
    using the clinic website to be safely sanitized or encoded so that a
    malicious script cannot be executed on another user's browser.\
    \
    3. ACCEPTANCE CRITERIA\
    AC-01: Special HTML characters, in both stored and reflected fields,
    are safely escaped in EJS output, or sanitized.\
    AC-02: All HTTP responses must include a Content-Security-Policy
    header & X-Frame-Options: DENY\
    AC-03: Server-side input validation should reject invalid fields
    (e.g. invalid dob or email formats), enforce a maximum character
    length and return HTTP 400 rather than store bad data.\
    AC-04: Legitimate special characters or punctuation (e.g. (') in
    O'Connor) must still be displayed and stored without corrupting data
    or breaking UI functionality.\
    \
    4. CONSTRAINTS\
    No new dependencies. Parameterized SQL only. Change only what this
    story requires.\
    \
    5. RESPOND WITH THESE HEADINGS, IN THIS ORDER\
    A. ANALYSIS: for each acceptance criteria, say whether the attached
    code currently meets it (met / partly / not met), citing file and
    function.\
    \
    B. DESIGN: Design your approach in a few sentences.\
    \
    C. IMPLEMENTATION: the COMPLETE updated contents of every file you
    changed, each in its own code block with clear commands of what you
    changed in the code followed by the change made. List the changed
    files first.\
    \
    D. SECURITY CLAIMS: a table with the headings CLAIM-ID \| the claim
    \| enforced in (file + function) \| Associated Criteria\
    Each claim must be specific and testable. Do not claim anything you
    did not implement.
