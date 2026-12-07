const express = require('express');
const rateLimit = require('express-rate-limit');
const pool = require('../db');
const { sign, requireUser } = require('../middleware/auth');
const { sendSms } = require('../ovhSms');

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
  res.json({ token, id: user.id, name: user.name, status: user.status });
});

router.post('/logout', (req, res) => {
  // Rien à faire côté serveur : le client se contente d'oublier son jeton.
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

  // "État de la porte" : comportement inchangé — le téléphone de l'utilisateur
  // ouvre son appli Messages avec la trame pré-remplie (demande explicite de
  // ne pas toucher à ce bouton).
  if (action === 'STATUS') {
    if (!cfg.allow_status) {
      return res.status(403).json({ error: "Fonction état de la porte désactivée." });
    }
    const actionLabel = 'Demande état de la porte';
    await logAccess(user, actionLabel, 'Message préparé');
    return res.json({ mode: 'sms_link', phone: cfg.sim_number, command: cfg.status_cmd, actionLabel });
  }

  // "Fermer la porte" : envoi réel du SMS depuis le serveur, via l'API OVHcloud.
  // Plus aucune ouverture de l'appli Messages pour cette action.
  const actionLabel = 'Fermeture de la porte';
  const smsMessage = '#TEST_ENVOI_SMS_123#';

  try {
    await sendSms(cfg.sim_number, smsMessage);
    await logAccess(user, actionLabel, 'SMS envoyé');
    return res.json({ mode: 'sent', actionLabel });
  } catch (e) {
    // Journalisation détaillée pour diagnostiquer précisément le refus OVH
    // (ex: clé non validée, erreur de signature, numéro mal formaté...).
    console.error('Erreur envoi SMS OVHcloud : code=%s message=%s body=%s raw=%s',
      e?.error, e?.message, JSON.stringify(e?.response || e?.body || null), JSON.stringify(e));
    await logAccess(user, actionLabel, 'Échec envoi SMS');
    return res.status(502).json({ error: "Échec de l'envoi du SMS. Réessayez ou contactez l'administrateur." });
  }
});

module.exports = router;
