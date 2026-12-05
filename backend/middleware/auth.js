const jwt = require('jsonwebtoken');

function sign(payload, expiresIn) {
  return jwt.sign(payload, process.env.JWT_SECRET, { expiresIn });
}

function verify(token) {
  return jwt.verify(token, process.env.JWT_SECRET);
}

// Authentification par en-tÃªte "Authorization: Bearer <token>" plutÃ´t que par
// cookie : les cookies posÃ©s par un domaine diffÃ©rent de celui du frontend
// (cas ici : GitHub Pages + Render) sont considÃ©rÃ©s "tiers" par de nombreux
// navigateurs (Safari/iOS en tÃªte) et bloquÃ©s silencieusement. Un en-tÃªte
// explicite ne dÃ©pend d'aucune politique de cookies tiers.
function getBearerToken(req) {
  const header = req.headers.authorization || '';
  const [scheme, token] = header.split(' ');
  if (scheme !== 'Bearer' || !token) return null;
  return token;
}

function requireAdmin(req, res, next) {
  try {
    const token = getBearerToken(req);
    if (!token) return res.status(401).json({ error: 'Non authentifiÃ©.' });
    const payload = verify(token);
    if (payload.role !== 'admin') throw new Error('rÃ´le invalide');
    req.admin = payload;
    next();
  } catch (e) {
    return res.status(401).json({ error: 'Session administrateur invalide ou expirÃ©e.' });
  }
}

function requireUser(req, res, next) {
  try {
    const token = getBearerToken(req);
    if (!token) return res.status(401).json({ error: 'Non identifiÃ©.' });
    const payload = verify(token);
    if (payload.role !== 'user') throw new Error('rÃ´le invalide');
    req.userId = payload.sub;
    next();
  } catch (e) {
    return res.status(401).json({ error: 'Session utilisateur invalide ou expirÃ©e.' });
  }
}

module.exports = { sign, verify, requireAdmin, requireUser };
