const path = require('path');
const express = require('express');
const session = require('express-session');
const cfg = require('./config');
const csrfProtection = require('./middleware/csrf');
const { requireLogin } = require('./middleware/auth');
const { appointmentsFor, patientIdFor } = require('./queries');

const app = express();
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, '..', 'views'));

app.use(express.static(path.join(__dirname, '..', 'public')));
app.use(express.urlencoded({ extended: true }));
app.use(session({ secret: process.env.SESSION_SECRET || 'clinic-secret', resave: false, saveUninitialized: false }));

app.use((req, res, next) => {
  req.user = req.session.user || null;
  res.locals.user = req.user;
  res.locals.flash = req.session.flash || null;
  delete req.session.flash;
  next();
});
app.use(csrfProtection);

app.get('/', requireLogin, (req, res) => {
  res.render('dashboard', {
    title: 'Dashboard',
    upcoming: appointmentsFor(req.user, { upcoming: true, limit: 5 }),
    patientId: req.user.role === 'patient' ? patientIdFor(req.user) : null,
  });
});
app.use('/', require('./routes/auth'));
app.use('/patients', require('./routes/patients'));
app.use('/appointments', require('./routes/appointments'));
app.use('/', require('./routes/records'));
app.use('/admin', require('./routes/admin'));

app.use((req, res) => res.status(404).render('error', { title: 'Not found', message: 'Page not found.' }));

if (require.main === module) {
  app.listen(cfg.port, () => console.log(`Meridian Clinic v0 running on http://localhost:${cfg.port}`));
}
module.exports = app;
