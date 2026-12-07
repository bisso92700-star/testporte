const jwt = require('jsonwebtoken');
const pool = require('../db');

function sign(payload, expiresIn) {
  return jwt.sign(payload, process.env.JWT_SECRET, { expiresIn });
}

function verify(token) {
  return jwt.verify(token, process.env.JWT_SECRET);
}

// Authentification par en-tête "Authorization: Bearer <token>" plutôt que par
// cookie : les cookies posés par un domaine différent de celui du frontend
// (cas ici : GitHub Pages + Render) sont considérés "tiers" par de nombreux
// navigateurs (Safari/iOS en tête) et bloqués silencieusement. Un en-tête
// explicite ne dépend d'aucune politique de cookies tiers.
function getBearerToken(req) {
  const header = req.headers.authorization || '';
  const [scheme, token] = header.split(' ');
  if (scheme !== 'Bearer' || !token) return null;
  return token;
}

// requireAdmin et requireUser vérifient à chaque requête que le
// "token_version" embarqué dans le jeton correspond toujours à la valeur
// actuelle en base (admins.token_version / users.token_version). Un jeton
// JWT est par nature impossible à invalider individuellement avant son
// expiration ; ce compteur sert de "disjoncteur" global : changer le PIN
// admin, régénérer un code utilisateur ou suspendre un utilisateur
// l'incrémente, ce qui invalide immédiatement tous les jetons émis avant ce
// changement, sans attendre leur expiration naturelle.
async function requireAdmin(req, res, next) {
  try {
    const token = getBearerToken(req);
    if (!token) return res.status(401).json({ error: 'Non authentifié.' });
    const payload = verify(token);
    if (payload.role !== 'admin') throw new Error('rôle invalide');

    const { rows } = await pool.query('SELECT token_version FROM admins WHERE id = 1');
    if (!rows[0] || rows[0].token_version !== payload.tv) {
      return res.status(401).json({ error: 'Session administrateur invalidée, reconnectez-vous.' });
    }

    req.admin = payload;
    next();
  } catch (e) {
    return res.status(401).json({ error: 'Session administrateur invalide ou expirée.' });
  }
}

async function requireUser(req, res, next) {
  try {
    const token = getBearerToken(req);
    if (!token) return res.status(401).json({ error: 'Non identifié.' });
    const payload = verify(token);
    if (payload.role !== 'user') throw new Error('rôle invalide');

    const { rows } = await pool.query(
      'SELECT id, name, status, token_version FROM users WHERE id = $1',
      [payload.sub]
    );
    const user = rows[0];
    if (!user || user.token_version !== payload.tv) {
      return res.status(401).json({ error: 'Session utilisateur invalidée, reconnectez-vous.' });
    }

    req.userId = user.id;
    req.user = user;
    next();
  } catch (e) {
    return res.status(401).json({ error: 'Session utilisateur invalide ou expirée.' });
  }
}

module.exports = { sign, verify, requireAdmin, requireUser };
