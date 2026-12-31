const express = require('express');
const rateLimit = require('express-rate-limit');
const pool = require('../db');
const { sign, verify, requireUser } = require('../middleware/auth');
const { sendSms } = require('../ovhSms');
const asyncHandler = require('../middleware/asyncHandler');
const { hashCode } = require('../utils/codeHash');
const { logLoginAttempt } = require('../utils/accessLog');
const { computedStreamUrl, computedControlUrl } = require('../utils/relayUrls');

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
  const ip = req.ip;
  if (!code) return res.status(400).json({ error: 'Code requis.' });

  const codeHash = hashCode(code);
  const { rows } = await pool.query(
    'SELECT id, name, status, token_version FROM users WHERE code_hash = $1',
    [codeHash]
  );
  const user = rows[0];
  if (!user) {
    await logLoginAttempt(pool, {
      userName: 'Code inconnu',
      action: 'Tentative de connexion',
      status: 'Échec de connexion',
      ip,
    });
    return res.status(404).json({ error: 'Identifiant inconnu.' });
  }

  const token = sign({ role: 'user', sub: user.id, tv: user.token_version }, '30d');
  await logLoginAttempt(pool, {
    userId: user.id,
    userName: user.name,
    action: 'Connexion à Big Trap',
    status: 'Connexion réussie',
    ip,
  });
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

// Packs (caméra) auxquels l'utilisateur connecté a accès. control_url n'est
// JAMAIS renvoyé ici : c'est le point de contrôle local (NAS...) et il ne
// doit être connu que du backend, qui seul l'appelle (voir /packs/:id/move
// ci-dessous). can_move indique juste au frontend s'il doit activer les
// flèches de direction.
router.get('/me/packs', requireUser, asyncHandler(async (req, res) => {
  const { rows } = await pool.query(
    `SELECT p.id, p.name, p.comment, p.stream_url, p.control_url, p.camera_ip
     FROM packs p
     JOIN user_packs up ON up.pack_id = p.id
     WHERE up.user_id = $1
     ORDER BY p.name`,
    [req.userId]
  );
  res.json({
    packs: rows.map((p) => ({
      id: p.id,
      name: p.name,
      comment: p.comment,
      stream_url: computedStreamUrl(p),
      can_move: Boolean(computedControlUrl(p)),
    })),
  });
}));

// Messages de communication actifs pour le bandeau de la page publique.
// Accessible SANS connexion (les messages "visible même déconnecté" doivent
// être vus par tout le monde) ; si un jeton utilisateur valide et non révoqué
// est présent, on l'utilise en plus pour inclure les messages ciblés sur cet
// utilisateur précis. Jamais d'erreur bloquante ici : un jeton absent,
// invalide ou expiré est simplement traité comme "non connecté".
router.get('/comm-messages/active', asyncHandler(async (req, res) => {
  let userId = null;
  const header = req.headers.authorization || '';
  const [scheme, token] = header.split(' ');
  if (scheme === 'Bearer' && token) {
    try {
      const payload = verify(token);
      if (payload.role === 'user') {
        const { rows } = await pool.query('SELECT token_version FROM users WHERE id = $1', [payload.sub]);
        if (rows[0] && rows[0].token_version === payload.tv) {
          userId = payload.sub;
        }
      }
    } catch (e) {
      // jeton absent / invalide / expiré : on continue en mode "non connecté"
    }
  }

  const { rows } = await pool.query(
    `SELECT m.message
     FROM comm_messages m
     WHERE now() BETWEEN m.starts_at AND m.ends_at
       AND (
         m.visible_when_logged_out = true
         OR ($1::uuid IS NOT NULL AND EXISTS (
           SELECT 1 FROM comm_message_users cmu WHERE cmu.message_id = m.id AND cmu.user_id = $1
         ))
       )
     ORDER BY m.starts_at`,
    [userId]
  );
  res.json({ messages: rows.map((r) => r.message) });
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
    await logAccess(user, actionLabelBase, 'Commande préparée', receiver);
    return res.json({
      mode: 'sms_link',
      phone: receiver.sim_number,
      command: receiver.status_cmd,
      actionLabel: actionLabelBase,
      receiverName: receiver.name,
    });
  }

  // "Fermer la porte" : envoi réel de la commande depuis le serveur, avec la trame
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
    await logAccess(user, actionLabelBase, 'Commande envoyée', receiver);
    return res.json({ mode: 'sent', actionLabel: actionLabelBase, receiverName: receiver.name });
  } catch (e) {
    console.error('Erreur envoi de la commande OVHcloud :', e.message);
    await logAccess(user, actionLabelBase, 'Échec envoi Commande', receiver);
    return res.status(502).json({ error: "Échec de l'envoi de la commande. Réessayez ou contactez l'administrateur." });
  }
}));

// Pilotage de la caméra d'un pack (flèches directionnelles). Big Trap ne
// parle jamais directement à la caméra : le backend relaie simplement la
// direction demandée vers control_url, le point de contrôle local propre à
// l'installation de l'utilisateur (ex: petit relais tournant sur son NAS,
// qui lui sait parler à la caméra en RTSP/ONVIF/API locale). L'accès est
// revérifié en base à chaque appel, comme pour /door/command.
const packMoveLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 60,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Trop de commandes caméra. Patientez un instant.' },
});

router.post('/packs/:id/move', packMoveLimiter, requireUser, asyncHandler(async (req, res) => {
  const direction = String(req.body.direction || '');
  if (!['up', 'down', 'left', 'right', 'home'].includes(direction)) {
    return res.status(400).json({ error: 'Direction invalide.' });
  }

  const { rows } = await pool.query(
    `SELECT p.id, p.name, p.control_url, p.camera_ip
     FROM packs p
     JOIN user_packs up ON up.pack_id = p.id
     WHERE p.id = $1 AND up.user_id = $2`,
    [req.params.id, req.userId]
  );
  const pack = rows[0];
  if (!pack) return res.status(403).json({ error: "Vous n'avez pas accès à ce pack." });
  const controlUrl = computedControlUrl(pack);
  if (!controlUrl) {
    return res.status(409).json({ error: 'Contrôle caméra non configuré pour ce pack. Contactez l’administrateur.' });
  }

  try {
    const url = new URL(controlUrl);
    url.searchParams.set('direction', direction);
    const response = await fetch(url.toString(), { method: 'POST', signal: AbortSignal.timeout(8000) });
    if (!response.ok) throw new Error(`Réponse HTTP ${response.status}`);
    res.json({ ok: true });
  } catch (e) {
    console.error('Erreur contrôle caméra pack', pack.id, ':', e.message);
    res.status(502).json({ error: 'Impossible de joindre le contrôle caméra (vérifiez que le relais local est bien en ligne).' });
  }
}));

// ============================================================
// Config caméras pour le relais (NAS). Appelée uniquement par le relais
// lui-même, jamais par un navigateur : protégée par RELAY_SECRET (un
// secret partagé, distinct du PIN admin et des codes utilisateurs), à
// définir UNE SEULE FOIS dans les variables d'environnement du backend ET
// dans docker-compose.yml sur le NAS. Elle ne change jamais ensuite, même
// en ajoutant/modifiant des packs : c'est tout l'intérêt de ce mécanisme.
router.get('/relay/cameras', asyncHandler(async (req, res) => {
  const secret = process.env.RELAY_SECRET;
  if (!secret || req.query.secret !== secret) {
    return res.status(401).json({ error: 'Secret relais invalide ou manquant.' });
  }

  const { rows } = await pool.query(
    `SELECT id, camera_ip, cam_user, cam_pass, rtsp_path, camera_type, onvif_port
     FROM packs
     WHERE camera_ip IS NOT NULL AND camera_ip <> ''
     ORDER BY name`
  );
  res.json({
    cameras: rows.map((r) => ({
      id: r.id,
      cameraIp: r.camera_ip,
      camUser: r.cam_user,
      camPass: r.cam_pass,
      rtspPath: r.rtsp_path,
      cameraType: r.camera_type,
      onvifPort: r.onvif_port,
    })),
  });
}));

module.exports = router;
