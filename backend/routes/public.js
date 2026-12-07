const express = require('express');
const rateLimit = require('express-rate-limit');
const pool = require('../db');
const { sign, requireUser } = require('../middleware/auth');
const { sendSms } = require('../ovhSms');
const asyncHandler = require('../middleware/asyncHandler');
const { hashCode } = require('../utils/codeHash');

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

// Le code utilisateur n'est jamais écrit en clair nulle part, y compris dans
// le journal d'accès : seul le nom (déjà nominatif) est conservé pour la
// traçabilité.
async function logAccess(user, action, status, receiver) {
  await pool.query(
    'INSERT INTO access_logs (user_id, user_name, receiver_id, receiver_name, action, status) VALUES ($1,$2,$3,$4,$5,$6)',
    [user.id, user.name, receiver?.id || null, receiver?.name || null, action, status]
  );
}

router.post('/login', loginLimiter, asyncHandler(async (req, res) => {
  const code = String(req.body.code || '').trim();
  if (!code) return res.status(400).json({ error: 'Code requis.' });

  const codeHash = hashCode(code);
  const { rows } = await pool.query(
    'SELECT id, name, status, token_version FROM users WHERE code_hash = $1',
    [codeHash]
  );
  const user = rows[0];
  if (!user) return res.status(404).json({ error: 'Identifiant inconnu.' });

  const token = sign({ role: 'user', sub: user.id, tv: user.token_version }, '30d');
  res.json({ token, id: user.id, name: user.name, status: user.status });
}));

router.post('/logout', (req, res) => {
  res.json({ ok: true });
});

router.get('/me', requireUser, asyncHandler(async (req, res) => {
  res.json({ user: { id: req.user.id, name: req.user.name, status: req.user.status } });
}));

// Récepteurs auxquels l'utilisateur connecté a accès (pour sa liste déroulante)
router.get('/me/receivers', requireUser, asyncHandler(async (req, res) => {
  const { rows } = await pool.query(
    `SELECT r.id, r.name, r.allow_status
     FROM receivers r
     JOIN user_receivers ur ON ur.receiver_id = r.id
     WHERE ur.user_id = $1
     ORDER BY r.name`,
    [req.userId]
  );
  res.json({ receivers: rows });
}));

// Déclenchement de la commande : on revérifie TOUJOURS en base (jamais le
// seul contenu du jeton) que l'utilisateur est actif et a bien accès au
// récepteur demandé au moment de l'appel.
router.post('/door/command', commandLimiter, requireUser, asyncHandler(async (req, res) => {
  const action = req.body.action === 'STATUS' ? 'STATUS' : 'CLOSE';
  const receiverId = req.body.receiverId;
  if (!receiverId) return res.status(400).json({ error: 'Récepteur requis.' });

  const user = req.user;

  const { rows: rrows } = await pool.query(
    `SELECT r.id, r.name, r.sim_number, r.status_cmd, r.allow_status
     FROM receivers r
     JOIN user_receivers ur ON ur.receiver_id = r.id
     WHERE r.id = $1 AND ur.user_id = $2`,
    [receiverId, req.userId]
  );
  const receiver = rrows[0];
  if (!receiver) return res.status(403).json({ error: "Vous n'avez pas accès à ce récepteur." });

  const actionLabelBase = action === 'STATUS' ? 'Demande état de la porte' : 'Fermeture de la porte';

  if (user.status !== 'ACTIVE') {
    await logAccess(user, actionLabelBase, 'Refusé (suspendu)', receiver);
    return res.status(403).json({ error: "Accès non autorisé - Contactez l'administrateur." });
  }

  // "État de la porte" : comportement inchangé — le téléphone de l'utilisateur
  // ouvre son appli Messages avec la trame pré-remplie.
  if (action === 'STATUS') {
    if (!receiver.allow_status) {
      return res.status(403).json({ error: 'Fonction état de la porte désactivée pour ce récepteur.' });
    }
    await logAccess(user, actionLabelBase, 'Message préparé', receiver);
    return res.json({
      mode: 'sms_link',
      phone: receiver.sim_number,
      command: receiver.status_cmd,
      actionLabel: actionLabelBase,
      receiverName: receiver.name,
    });
  }

  // "Fermer la porte" : envoi réel du SMS depuis le serveur, avec la trame
  // active de CE récepteur, via l'API OVHcloud.
  const { rows: frows } = await pool.query(
    'SELECT command FROM receiver_frames WHERE receiver_id = $1 AND is_active = true LIMIT 1',
    [receiver.id]
  );
  const frame = frows[0];
  if (!frame) {
    return res.status(409).json({
      error: `Aucune trame de fermeture active pour "${receiver.name}". Contactez l'administrateur.`,
    });
  }

  try {
    await sendSms(receiver.sim_number, frame.command);
    await logAccess(user, actionLabelBase, 'SMS envoyé', receiver);
    return res.json({ mode: 'sent', actionLabel: actionLabelBase, receiverName: receiver.name });
  } catch (e) {
    console.error('Erreur envoi SMS OVHcloud :', e.message);
    await logAccess(user, actionLabelBase, 'Échec envoi SMS', receiver);
    return res.status(502).json({ error: "Échec de l'envoi du SMS. Réessayez ou contactez l'administrateur." });
  }
}));

module.exports = router;
