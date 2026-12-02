const { randomBytes, timingSafeEqual } = require('node:crypto');

const TOKEN_LENGTH = 64;

const csrfProtection = (req, res, next) => {
  if (!req.session.csrfToken) {
    req.session.csrfToken = randomBytes(TOKEN_LENGTH / 2).toString('hex');
  }
  res.locals.csrfToken = req.session.csrfToken;

  if (req.method === 'POST') {
    const submitted = req.body && req.body._csrf;
    if (typeof submitted !== 'string' || !/^[a-f0-9]{64}$/.test(submitted)) {
      return res.status(403).render('error', { title: 'Forbidden', message: 'Invalid or missing security token.' });
    }

    const expectedToken = Buffer.from(req.session.csrfToken, 'hex');
    const submittedToken = Buffer.from(submitted, 'hex');
    if (!timingSafeEqual(expectedToken, submittedToken)) {
      return res.status(403).render('error', { title: 'Forbidden', message: 'Invalid or missing security token.' });
    }
  }

  next();
};

module.exports = csrfProtection;
