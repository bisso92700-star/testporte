const jwt = require('jsonwebtoken');

function sign(payload, expiresIn) {
  return jwt.sign(payload, process.env.JWT_SECRET, { expiresIn });
}

function verify(token) {
  return jwt.verify(token, process.env.JWT_SECRET);
}

// Options de cookie communes : httpOnly (inaccessible en JS), secure (HTTPS
// uniquement), sameSite=none (nécessaire car frontend et backend sont sur
// des origines différentes). Fonctionne car Render fournit HTTPS gratuitement.
function cookieOptions(maxAgeMs) {
  return {
    httpOnly: true,
    secure: true,
    sameSite: 'none',
    path: '/',
    maxAge: maxAgeMs,
  };
}

function requireAdmin(req, res, next) {
  try {
    const token = req.cookies.admin_token;
    if (!token) return res.status(401).json({ error: 'Non authentifié.' });
    const payload = verify(token);
    if (payload.role !== 'admin') throw new Error('rôle invalide');
    req.admin = payload;
    next();
  } catch (e) {
    res.clearCookie('admin_token', { path: '/' });
    return res.status(401).json({ error: 'Session administrateur invalide ou expirée.' });
  }
}

function requireUser(req, res, next) {
  try {
    const token = req.cookies.user_token;
    if (!token) return res.status(401).json({ error: 'Non identifié.' });
    const payload = verify(token);
    if (payload.role !== 'user') throw new Error('rôle invalide');
    req.userId = payload.sub;
    next();
  } catch (e) {
    res.clearCookie('user_token', { path: '/' });
    return res.status(401).json({ error: 'Session utilisateur invalide ou expirée.' });
  }
}

module.exports = { sign, verify, requireAdmin, requireUser, cookieOptions };
