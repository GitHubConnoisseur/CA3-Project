const path = require('path');
const express = require('express');
const session = require('express-session');
const cfg = require('./config');
const csrfProtection = require('./middleware/csrf');
const { requireLogin } = require('./middleware/auth');
const { appointmentsFor, patientIdFor } = require('./queries');

const app = express();
app.disable('x-powered-by');
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, '..', 'views'));

// AI SECURITY: SEC-05 - Set Content-Security-Policy and X-Frame-Options headers before routes
app.use((req, res, next) => {
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
  );
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  next();
});

app.use(express.static(path.join(__dirname, '..', 'public')));
app.use(express.urlencoded({ extended: true }));
// v0 session initialization
// app.use(session({ secret: process.env.SESSION_SECRET || 'clinic-secret', resave: false, saveUninitialized: false }));

// AI SECURITY: SEC-04 Secure Cookie Configuration & 15-Minute Timeout (AC-01, AC-04)
app.use(session({
    secret: process.env.SESSION_SECRET || 'clinic-secret',
    resave: false,
    saveUninitialized: false,
    rolling: true, // V2 Manual Fix - Resets the session's expiration countdown to prevent active users being logged off.
    name: 'connect.sid',
    cookie: {
        httpOnly: true,         // AC-01: Blocks client-side JS access to cookie
        sameSite: 'strict',     // AC-01: Enforces strict SameSite policy against CSRF
        secure: false,          // AC-01: Set to false for local HTTP development (set to true in HTTPS production)
        maxAge: 15 * 60 * 1000  // AC-04: 15-minute inactivity session expiration (in ms)
    }
}));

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

// AI SECURITY: Centralized error handling middleware to catch database errors and unexpected exceptions, preventing debug details or stack traces from leaking to users
app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).render('error', { title: 'Error', message: 'An unexpected error occurred.' });
});

if (require.main === module) {
  app.listen(cfg.port, () => console.log(`Meridian Clinic v0 running on http://localhost:${cfg.port}`));
}
module.exports = app;