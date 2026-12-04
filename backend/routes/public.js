const express = require('express');
const rateLimit = require('express-rate-limit');
const pool = require('../db');
const { sign, requireUser, cookieOptions } = require('../middleware/auth');

const router = express.Router();

// Protection anti-bruteforce : les codes utilisateurs sont souvent courts,
// donc on limite fortement le nombre de tentatives par IP.
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 15,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Trop de tentatives. Réessayez dans quelques minutes.' },
});

const commandLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Trop de commandes envoyées. Patientez une minute.' },
});

async function logAccess(user, action, status) {
  await pool.query(
    'INSERT INTO access_logs (user_id, user_name, user_code, action, status) VALUES ($1,$2,$3,$4,$5)',
    [user.id, user.name, user.code, action, status]
  );
}

// État public minimal (jamais le numéro du module ni aucun secret)
router.get('/status', async (req, res) => {
  const { rows } = await pool.query(
    "SELECT (sim_number IS NOT NULL AND sim_number <> '') AS ready, allow_status FROM receiver_config WHERE id = 1"
  );
  const cfg = rows[0] || { ready: false, allow_status: false };
  res.json({ ready: cfg.ready, allowStatus: cfg.allow_status });
});

router.post('/login', loginLimiter, async (req, res) => {
  const code = String(req.body.code || '').trim();
  if (!code) return res.status(400).json({ error: 'Code requis.' });

  const { rows } = await pool.query(
    'SELECT id, name, code, status FROM users WHERE LOWER(code) = LOWER($1)',
    [code]
  );
  const user = rows[0];
  if (!user) return res.status(404).json({ error: 'Identifiant inconnu.' });

  const token = sign({ role: 'user', sub: user.id }, '30d');
  res.cookie('user_token', token, cookieOptions(30 * 24 * 60 * 60 * 1000));
  res.json({ id: user.id, name: user.name, status: user.status });
});

router.post('/logout', (req, res) => {
  res.clearCookie('user_token', { path: '/' });
  res.json({ ok: true });
});

router.get('/me', requireUser, async (req, res) => {
  const { rows } = await pool.query('SELECT id, name, status FROM users WHERE id = $1', [req.userId]);
  if (!rows[0]) return res.status(404).json({ user: null });
  res.json({ user: rows[0] });
});

// Déclenchement de la commande : on revérifie TOUJOURS en base (jamais le
// seul contenu du cookie) que l'utilisateur est bien actif au moment de l'appel.
router.post('/door/command', commandLimiter, requireUser, async (req, res) => {
  const action = req.body.action === 'STATUS' ? 'STATUS' : 'CLOSE';

  const { rows: urows } = await pool.query('SELECT id, name, code, status FROM users WHERE id = $1', [req.userId]);
  const user = urows[0];
  if (!user) return res.status(401).json({ error: 'Utilisateur introuvable.' });

  if (user.status !== 'ACTIVE') {
    await logAccess(user, action === 'STATUS' ? 'Demande état de la porte' : 'Fermeture de la porte', 'Refusé (suspendu)');
    return res.status(403).json({ error: "Accès non autorisé - Contactez l'administrateur." });
  }

  const { rows: crows } = await pool.query(
    'SELECT sim_number, close_cmd, status_cmd, allow_status FROM receiver_config WHERE id = 1'
  );
  const cfg = crows[0];
  if (!cfg || !cfg.sim_number) {
    return res.status(409).json({ error: "Module récepteur non configuré - Contactez l'administrateur." });
  }
  if (action === 'STATUS' && !cfg.allow_status) {
    return res.status(403).json({ error: "Fonction état de la porte désactivée." });
  }

  const command = action === 'STATUS' ? cfg.status_cmd : cfg.close_cmd;
  const actionLabel = action === 'STATUS' ? 'Demande état de la porte' : 'Fermeture de la porte';

  await logAccess(user, actionLabel, 'Message préparé');

  // Le numéro n'est transmis qu'à un utilisateur authentifié et actif, au
  // moment précis de l'action (nécessaire pour construire le SMS depuis son
  // téléphone), et chaque remise est journalisée côté serveur.
  res.json({ phone: cfg.sim_number, command, actionLabel });
});

module.exports = router;
