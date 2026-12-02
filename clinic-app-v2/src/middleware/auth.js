const requireLogin = (req, res, next) => (req.session.user ? next() : res.redirect('/login'));

const requireRole = (...roles) => (req, res, next) => {
  if (!req.session.user) return res.redirect('/login');
  if (!roles.includes(req.session.user.role)) {
    return res.status(403).render('error', { title: 'Forbidden', message: 'You do not have permission to view this page.' });
  }
  next();
};

module.exports = { requireLogin, requireRole };
