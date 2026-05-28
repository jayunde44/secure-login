// middleware/auth.js
// Protects routes that require a logged-in user

function requireAuth(req, res, next) {
  if (req.session && req.session.userId) {
    return next();
  }
  return res.status(401).json({ error: 'Unauthorized. Please log in.' });
}

function requireNoAuth(req, res, next) {
  if (req.session && req.session.userId) {
    return res.redirect('/dashboard.html');
  }
  return next();
}

module.exports = { requireAuth, requireNoAuth };
