const express = require('express');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const pool = require('../db');
const { sign, requireAdmin } = require('../middleware/auth');
const asyncHandler = require('../middleware/asyncHandler');
const { hashCode } = require('../utils/codeHash');
const { logLoginAttempt } = require('../utils/accessLog');
const { getRemainingCredits, getCreditPackPrices, getInvoices } = require('../ovhSms');
const { computedStreamUrl, computedControlUrl } = require('../utils/relayUrls');

const MIN_USER_CODE_LENGTH = 6;

const router = express.Router();

const adminLoginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 8,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Trop de tentatives. Réessayez plus tard.' },
});

router.post('/login', adminLoginLimiter, asyncHandler(async (req, res) => {
  const pin = String(req.body.pin || '');
  const ip = req.ip;
  const { rows } = await pool.query('SELECT pin_hash, token_version FROM admins WHERE id = 1');
  const admin = rows[0];
  if (!admin) {
    return res.status(500).json({ error: "Compte administrateur non initialisé (vérifiez ADMIN_INITIAL_PIN au démarrage)." });
  }

  const ok = await bcrypt.compare(pin, admin.pin_hash);
  if (!ok) {
    await logLoginAttempt(pool, {
      userName: 'Administrateur',
      action: 'Tentative de connexion admin',
      status: 'Échec de connexion',
      ip,
    });
    return res.status(401).json({ error: 'Code PIN administrateur incorrect.' });
  }

  const token = sign({ role: 'admin', tv: admin.token_version }, '2h');
  await logLoginAttempt(pool, {
    userName: 'Administrateur',
    action: "Connexion à l'administration",
    status: 'Connexion réussie',
    ip,
  });
  res.json({ token });
}));

router.post('/logout', (req, res) => {
  res.json({ ok: true });
});

// Tout ce qui suit nécessite une session admin valide
router.use(requireAdmin);

router.put('/pin', asyncHandler(async (req, res) => {
  const currentPin = String(req.body.currentPin || '');
  const newPin = String(req.body.newPin || '');
  if (newPin.length < 4) {
    return res.status(400).json({ error: 'Le nouveau PIN doit contenir au moins 4 caractères (lettres, chiffres et caractères spéciaux autorisés).' });
  }

  const { rows } = await pool.query('SELECT pin_hash FROM admins WHERE id = 1');
  const ok = await bcrypt.compare(currentPin, rows[0].pin_hash);
  if (!ok) return res.status(401).json({ error: 'PIN actuel incorrect.' });

  const newHash = await bcrypt.hash(newPin, 12);
  // On incrémente token_version : tous les jetons admin émis avant ce
  // changement (y compris la session en cours) deviennent invalides. C'est
  // volontaire — un changement de PIN doit forcer une reconnexion partout.
  await pool.query(
    'UPDATE admins SET pin_hash = $1, token_version = token_version + 1, updated_at = now() WHERE id = 1',
    [newHash]
  );
  res.json({ ok: true });
}));

// ============================================================
// Utilisateurs (avec leurs récepteurs accessibles)
// ============================================================

router.get('/users', asyncHandler(async (req, res) => {
  const { rows } = await pool.query(`
    SELECT u.id, u.name, u.status, u.created_at,
           COALESCE(
             json_agg(DISTINCT jsonb_build_object('id', r.id, 'name', r.name))
             FILTER (WHERE r.id IS NOT NULL), '[]'
           ) AS receivers,
           COALESCE(
             json_agg(DISTINCT jsonb_build_object('id', p.id, 'name', p.name))
             FILTER (WHERE p.id IS NOT NULL), '[]'
           ) AS packs
    FROM users u
    LEFT JOIN user_receivers ur ON ur.user_id = u.id
    LEFT JOIN receivers r ON r.id = ur.receiver_id
    LEFT JOIN user_packs up ON up.user_id = u.id
    LEFT JOIN packs p ON p.id = up.pack_id
    GROUP BY u.id
    ORDER BY u.created_at DESC
  `);
  // Le tri par nom se fait ici (après dédoublonnage) plutôt que dans la
  // requête : json_agg(DISTINCT ...) ne permet pas un ORDER BY fiable sur
  // un champ interne de l'objet agrégé.
  for (const u of rows) {
    u.receivers.sort((a, b) => a.name.localeCompare(b.name));
    u.packs.sort((a, b) => a.name.localeCompare(b.name));
  }
  res.json({ users: rows });
}));

router.post('/users', asyncHandler(async (req, res) => {
  const name = String(req.body.name || '').trim();
  const code = String(req.body.code || '').trim();
  const status = req.body.status === 'SUSPENDED' ? 'SUSPENDED' : 'ACTIVE';
  const receiverIds = Array.isArray(req.body.receiverIds) ? req.body.receiverIds : [];
  const packIds = Array.isArray(req.body.packIds) ? req.body.packIds : [];
  if (!name || !code) return res.status(400).json({ error: 'Nom et code requis.' });
  if (code.length < MIN_USER_CODE_LENGTH) {
    return res.status(400).json({ error: `Le code doit contenir au moins ${MIN_USER_CODE_LENGTH} caractères.` });
  }

  // Le code n'est jamais stocké en clair : seul son empreinte (HMAC) est
  // conservée. Il n'est donc plus récupérable après coup — l'administrateur
  // doit le noter maintenant (il est encore visible dans le champ du
  // formulaire côté interface).
  const codeHash = hashCode(code);

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const { rows } = await client.query(
      'INSERT INTO users (name, code_hash, status) VALUES ($1,$2,$3) RETURNING id, name, status, created_at',
      [name, codeHash, status]
    );
    const user = rows[0];
    for (const rid of receiverIds) {
      await client.query(
        'INSERT INTO user_receivers (user_id, receiver_id) VALUES ($1,$2) ON CONFLICT DO NOTHING',
        [user.id, rid]
      );
    }
    for (const pid of packIds) {
      await client.query(
        'INSERT INTO user_packs (user_id, pack_id) VALUES ($1,$2) ON CONFLICT DO NOTHING',
        [user.id, pid]
      );
    }
    await client.query('COMMIT');
    res.status(201).json({ user });
  } catch (e) {
    await client.query('ROLLBACK');
    if (e.code === '23505') return res.status(409).json({ error: 'Cet identifiant est déjà attribué.' });
    throw e;
  } finally {
    client.release();
  }
}));

router.patch('/users/:id', asyncHandler(async (req, res) => {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');

    const fields = [];
    const values = [];
    let i = 1;
    // Un changement de statut ou de code doit invalider immédiatement toute
    // session déjà ouverte pour cet utilisateur (voir token_version dans
    // middleware/auth.js).
    let bumpTokenVersion = false;

    if (req.body.status !== undefined) {
      if (!['ACTIVE', 'SUSPENDED'].includes(req.body.status)) {
        await client.query('ROLLBACK');
        return res.status(400).json({ error: 'Statut invalide.' });
      }
      fields.push(`status = $${i++}`);
      values.push(req.body.status);
      bumpTokenVersion = true;
    }
    if (req.body.name !== undefined) {
      const name = String(req.body.name).trim();
      if (!name) { await client.query('ROLLBACK'); return res.status(400).json({ error: 'Nom requis.' }); }
      fields.push(`name = $${i++}`);
      values.push(name);
    }
    if (req.body.code !== undefined) {
      const code = String(req.body.code).trim();
      if (code.length < MIN_USER_CODE_LENGTH) {
        await client.query('ROLLBACK');
        return res.status(400).json({ error: `Le code doit contenir au moins ${MIN_USER_CODE_LENGTH} caractères.` });
      }
      fields.push(`code_hash = $${i++}`);
      values.push(hashCode(code));
      bumpTokenVersion = true;
    }
    if (bumpTokenVersion) fields.push('token_version = token_version + 1');

    let user;
    if (fields.length) {
      fields.push('updated_at = now()');
      values.push(req.params.id);
      const { rows } = await client.query(
        `UPDATE users SET ${fields.join(', ')} WHERE id = $${i} RETURNING id, name, status`,
        values
      );
      user = rows[0];
    } else {
      const { rows } = await client.query('SELECT id, name, status FROM users WHERE id = $1', [req.params.id]);
      user = rows[0];
    }

    if (!user) {
      await client.query('ROLLBACK');
      return res.status(404).json({ error: 'Utilisateur introuvable.' });
    }

    if (Array.isArray(req.body.receiverIds)) {
      await client.query('DELETE FROM user_receivers WHERE user_id = $1', [user.id]);
      for (const rid of req.body.receiverIds) {
        await client.query(
          'INSERT INTO user_receivers (user_id, receiver_id) VALUES ($1,$2) ON CONFLICT DO NOTHING',
          [user.id, rid]
        );
      }
    }

    if (Array.isArray(req.body.packIds)) {
      await client.query('DELETE FROM user_packs WHERE user_id = $1', [user.id]);
      for (const pid of req.body.packIds) {
        await client.query(
          'INSERT INTO user_packs (user_id, pack_id) VALUES ($1,$2) ON CONFLICT DO NOTHING',
          [user.id, pid]
        );
      }
    }

    await client.query('COMMIT');
    res.json({ user });
  } catch (e) {
    await client.query('ROLLBACK');
    if (e.code === '23505') return res.status(409).json({ error: 'Ce code est déjà attribué à un autre utilisateur.' });
    throw e;
  } finally {
    client.release();
  }
}));

router.delete('/users/:id', asyncHandler(async (req, res) => {
  await pool.query('DELETE FROM users WHERE id = $1', [req.params.id]);
  res.json({ ok: true });
}));

// ============================================================
// Récepteurs
// ============================================================

router.get('/receivers', asyncHandler(async (req, res) => {
  const { rows } = await pool.query(`
    SELECT r.id, r.name, r.status_cmd, r.allow_status,
           (r.sim_number IS NOT NULL AND r.sim_number <> '') AS sim_configured,
           COALESCE(
             json_agg(json_build_object('id', f.id, 'label', f.label, 'command', f.command, 'isActive', f.is_active) ORDER BY f.created_at)
             FILTER (WHERE f.id IS NOT NULL), '[]'
           ) AS frames
    FROM receivers r
    LEFT JOIN receiver_frames f ON f.receiver_id = r.id
    GROUP BY r.id
    ORDER BY r.name
  `);
  res.json({ receivers: rows });
}));

router.post('/receivers', asyncHandler(async (req, res) => {
  const name = String(req.body.name || '').trim();
  const simNumber = String(req.body.simNumber || '').trim();
  const statusCmd = String(req.body.statusCmd || '').trim() || '#PWD1234#STATUS?';
  const allowStatus = Boolean(req.body.allowStatus);
  if (!name || !simNumber) return res.status(400).json({ error: 'Nom et numéro requis.' });

  try {
    const { rows } = await pool.query(
      'INSERT INTO receivers (name, sim_number, status_cmd, allow_status) VALUES ($1,$2,$3,$4) RETURNING id, name, status_cmd, allow_status',
      [name, simNumber, statusCmd, allowStatus]
    );
    res.status(201).json({ receiver: { ...rows[0], sim_configured: true, frames: [] } });
  } catch (e) {
    if (e.code === '23505') return res.status(409).json({ error: 'Ce nom de récepteur est déjà utilisé.' });
    throw e;
  }
}));

router.patch('/receivers/:id', asyncHandler(async (req, res) => {
  const fields = [];
  const values = [];
  let i = 1;
  if (req.body.name !== undefined) { fields.push(`name = $${i++}`); values.push(String(req.body.name).trim()); }
  if (req.body.simNumber) { fields.push(`sim_number = $${i++}`); values.push(String(req.body.simNumber).trim()); }
  if (req.body.statusCmd !== undefined) { fields.push(`status_cmd = $${i++}`); values.push(String(req.body.statusCmd).trim() || '#PWD1234#STATUS?'); }
  if (req.body.allowStatus !== undefined) { fields.push(`allow_status = $${i++}`); values.push(Boolean(req.body.allowStatus)); }
  if (!fields.length) return res.status(400).json({ error: 'Rien à mettre à jour.' });

  fields.push('updated_at = now()');
  values.push(req.params.id);

  try {
    const { rows } = await pool.query(
      `UPDATE receivers SET ${fields.join(', ')} WHERE id = $${i} RETURNING id, name, status_cmd, allow_status`,
      values
    );
    if (!rows[0]) return res.status(404).json({ error: 'Récepteur introuvable.' });
    res.json({ receiver: rows[0] });
  } catch (e) {
    if (e.code === '23505') return res.status(409).json({ error: 'Ce nom de récepteur est déjà utilisé.' });
    throw e;
  }
}));

router.delete('/receivers/:id', asyncHandler(async (req, res) => {
  await pool.query('DELETE FROM receivers WHERE id = $1', [req.params.id]);
  res.json({ ok: true });
}));

// Révélation ponctuelle du numéro, protégée par ré-authentification PIN.
router.post('/receivers/:id/reveal', asyncHandler(async (req, res) => {
  const pin = String(req.body.currentPin || '');
  const { rows: arows } = await pool.query('SELECT pin_hash FROM admins WHERE id = 1');
  const ok = await bcrypt.compare(pin, arows[0].pin_hash);
  if (!ok) return res.status(401).json({ error: 'PIN incorrect.' });

  const { rows } = await pool.query('SELECT sim_number FROM receivers WHERE id = $1', [req.params.id]);
  if (!rows[0]) return res.status(404).json({ error: 'Récepteur introuvable.' });
  res.json({ simNumber: rows[0].sim_number });
}));

// ============================================================
// Packs (caméra + routeur + relais Wi-Fi 4 canaux)
// ============================================================
// On ne demande à l'admin QUE les identifiants caméra (camera_ip/cam_user/
// cam_pass/rtsp_path) : stream_url et control_url sont calculés tout seuls
// (voir utils/relayUrls.js) à partir de RELAY_BASE_URL + l'id du pack. Le
// relais déployé sur le NAS va chercher ces mêmes identifiants tout seul
// (GET /api/relay/cameras) : aucune manipulation sur le NAS n'est nécessaire
// quand on ajoute/modifie un pack ici. streamUrl/controlUrl restent
// acceptés en saisie manuelle pour un besoin avancé (ils sont alors
// prioritaires sur le calcul automatique). cam_pass et control_url calculé
// ne sont jamais renvoyés à l'utilisateur final (voir /me/packs dans
// public.js) : seul le backend (et cette interface admin) y a accès.

function packOut(pack) {
  return {
    id: pack.id,
    name: pack.name,
    comment: pack.comment,
    cameraIp: pack.camera_ip,
    camUser: pack.cam_user,
    camPass: pack.cam_pass,
    rtspPath: pack.rtsp_path,
    cameraType: pack.camera_type,
    onvifPort: pack.onvif_port,
    streamUrlOverride: pack.stream_url,
    controlUrlOverride: pack.control_url,
    streamUrl: computedStreamUrl(pack),
    controlUrl: computedControlUrl(pack),
    createdAt: pack.created_at,
  };
}

router.get('/packs', asyncHandler(async (req, res) => {
  const { rows } = await pool.query(
    'SELECT id, name, comment, stream_url, control_url, camera_ip, cam_user, cam_pass, rtsp_path, camera_type, onvif_port, created_at FROM packs ORDER BY name'
  );
  res.json({ packs: rows.map(packOut) });
}));

router.post('/packs', asyncHandler(async (req, res) => {
  const name = String(req.body.name || '').trim();
  const comment = String(req.body.comment || '').trim();
  const cameraIp = String(req.body.cameraIp || '').trim();
  const camUser = String(req.body.camUser || '').trim();
  const camPass = String(req.body.camPass || '').trim();
  const rtspPath = String(req.body.rtspPath || 'stream2').trim() || 'stream2';
  const cameraType = String(req.body.cameraType || 'tapo').trim() === 'onvif' ? 'onvif' : 'tapo';
  const onvifPort = String(req.body.onvifPort || '').trim();
  const streamUrl = String(req.body.streamUrl || '').trim();
  const controlUrl = String(req.body.controlUrl || '').trim();
  if (!name) return res.status(400).json({ error: 'Nom du pack requis.' });

  try {
    const { rows } = await pool.query(
      `INSERT INTO packs (name, comment, camera_ip, cam_user, cam_pass, rtsp_path, camera_type, onvif_port, stream_url, control_url)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
       RETURNING id, name, comment, stream_url, control_url, camera_ip, cam_user, cam_pass, rtsp_path, camera_type, onvif_port, created_at`,
      [name, comment || null, cameraIp || null, camUser || null, camPass || null, rtspPath, cameraType, onvifPort || null, streamUrl || null, controlUrl || null]
    );
    res.status(201).json({ pack: packOut(rows[0]) });
  } catch (e) {
    if (e.code === '23505') return res.status(409).json({ error: 'Ce nom de pack est déjà utilisé.' });
    throw e;
  }
}));

router.patch('/packs/:id', asyncHandler(async (req, res) => {
  const fields = [];
  const values = [];
  let i = 1;
  if (req.body.name !== undefined) { fields.push(`name = $${i++}`); values.push(String(req.body.name).trim()); }
  if (req.body.comment !== undefined) { fields.push(`comment = $${i++}`); values.push(String(req.body.comment).trim() || null); }
  if (req.body.cameraIp !== undefined) { fields.push(`camera_ip = $${i++}`); values.push(String(req.body.cameraIp).trim() || null); }
  if (req.body.camUser !== undefined) { fields.push(`cam_user = $${i++}`); values.push(String(req.body.camUser).trim() || null); }
  if (req.body.camPass !== undefined) { fields.push(`cam_pass = $${i++}`); values.push(String(req.body.camPass).trim() || null); }
  if (req.body.rtspPath !== undefined) { fields.push(`rtsp_path = $${i++}`); values.push(String(req.body.rtspPath).trim() || 'stream2'); }
  if (req.body.cameraType !== undefined) { fields.push(`camera_type = $${i++}`); values.push(String(req.body.cameraType).trim() === 'onvif' ? 'onvif' : 'tapo'); }
  if (req.body.onvifPort !== undefined) { fields.push(`onvif_port = $${i++}`); values.push(String(req.body.onvifPort).trim() || null); }
  if (req.body.streamUrl !== undefined) { fields.push(`stream_url = $${i++}`); values.push(String(req.body.streamUrl).trim() || null); }
  if (req.body.controlUrl !== undefined) { fields.push(`control_url = $${i++}`); values.push(String(req.body.controlUrl).trim() || null); }
  if (!fields.length) return res.status(400).json({ error: 'Rien à mettre à jour.' });

  fields.push('updated_at = now()');
  values.push(req.params.id);

  try {
    const { rows } = await pool.query(
      `UPDATE packs SET ${fields.join(', ')} WHERE id = $${i} RETURNING id, name, comment, stream_url, control_url, camera_ip, cam_user, cam_pass, rtsp_path, camera_type, onvif_port, created_at`,
      values
    );
    if (!rows[0]) return res.status(404).json({ error: 'Pack introuvable.' });
    res.json({ pack: packOut(rows[0]) });
  } catch (e) {
    if (e.code === '23505') return res.status(409).json({ error: 'Ce nom de pack est déjà utilisé.' });
    throw e;
  }
}));

router.delete('/packs/:id', asyncHandler(async (req, res) => {
  await pool.query('DELETE FROM packs WHERE id = $1', [req.params.id]);
  res.json({ ok: true });
}));

// ============================================================
// Trames de fermeture (liées à un récepteur)
// ============================================================

router.get('/receivers/:id/frames', asyncHandler(async (req, res) => {
  const { rows } = await pool.query(
    'SELECT id, label, command, is_active FROM receiver_frames WHERE receiver_id = $1 ORDER BY created_at',
    [req.params.id]
  );
  res.json({ frames: rows });
}));

router.post('/receivers/:id/frames', asyncHandler(async (req, res) => {
  const label = String(req.body.label || '').trim();
  const command = String(req.body.command || '').trim();
  const isActive = Boolean(req.body.isActive);
  if (!label || !command) return res.status(400).json({ error: 'Libellé et trame requis.' });

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    if (isActive) {
      await client.query('UPDATE receiver_frames SET is_active = false WHERE receiver_id = $1', [req.params.id]);
    }
    const { rows } = await client.query(
      'INSERT INTO receiver_frames (receiver_id, label, command, is_active) VALUES ($1,$2,$3,$4) RETURNING id, label, command, is_active',
      [req.params.id, label, command, isActive]
    );
    await client.query('COMMIT');
    res.status(201).json({ frame: rows[0] });
  } catch (e) {
    await client.query('ROLLBACK');
    throw e;
  } finally {
    client.release();
  }
}));

router.patch('/receivers/:id/frames/:frameId', asyncHandler(async (req, res) => {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');

    if (req.body.isActive === true) {
      await client.query('UPDATE receiver_frames SET is_active = false WHERE receiver_id = $1', [req.params.id]);
    }

    const fields = [];
    const values = [];
    let i = 1;
    if (req.body.label !== undefined) { fields.push(`label = $${i++}`); values.push(String(req.body.label).trim()); }
    if (req.body.command !== undefined) { fields.push(`command = $${i++}`); values.push(String(req.body.command).trim()); }
    if (req.body.isActive === true) fields.push('is_active = true');
    if (req.body.isActive === false) fields.push('is_active = false');

    if (!fields.length) {
      await client.query('ROLLBACK');
      return res.status(400).json({ error: 'Rien à mettre à jour.' });
    }

    fields.push('updated_at = now()');
    values.push(req.params.frameId, req.params.id);

    const { rows } = await client.query(
      `UPDATE receiver_frames SET ${fields.join(', ')} WHERE id = $${i} AND receiver_id = $${i + 1} RETURNING id, label, command, is_active`,
      values
    );
    if (!rows[0]) {
      await client.query('ROLLBACK');
      return res.status(404).json({ error: 'Trame introuvable.' });
    }

    await client.query('COMMIT');
    res.json({ frame: rows[0] });
  } catch (e) {
    await client.query('ROLLBACK');
    throw e;
  } finally {
    client.release();
  }
}));

router.delete('/receivers/:id/frames/:frameId', asyncHandler(async (req, res) => {
  await pool.query('DELETE FROM receiver_frames WHERE id = $1 AND receiver_id = $2', [req.params.frameId, req.params.id]);
  res.json({ ok: true });
}));

// ============================================================
// Journal d'accès
// ============================================================

// ============================================================
// Messages de communication (bandeau sur la page publique)
// ============================================================

const MAX_COMM_MESSAGE_LENGTH = 500;

function isValidDateRange(startsAt, endsAt) {
  const start = new Date(startsAt);
  const end = new Date(endsAt);
  return !isNaN(start.getTime()) && !isNaN(end.getTime()) && end > start;
}

router.get('/comm-messages', asyncHandler(async (req, res) => {
  const { rows } = await pool.query(`
    SELECT m.id, m.message, m.starts_at, m.ends_at, m.visible_when_logged_out,
           COALESCE(
             json_agg(json_build_object('id', u.id, 'name', u.name) ORDER BY u.name)
             FILTER (WHERE u.id IS NOT NULL), '[]'
           ) AS users
    FROM comm_messages m
    LEFT JOIN comm_message_users cmu ON cmu.message_id = m.id
    LEFT JOIN users u ON u.id = cmu.user_id
    GROUP BY m.id
    ORDER BY m.starts_at DESC
  `);
  res.json({ messages: rows });
}));

router.post('/comm-messages', asyncHandler(async (req, res) => {
  const message = String(req.body.message || '').trim();
  const startsAt = req.body.startsAt;
  const endsAt = req.body.endsAt;
  const visibleWhenLoggedOut = Boolean(req.body.visibleWhenLoggedOut);
  const userIds = Array.isArray(req.body.userIds) ? req.body.userIds : [];

  if (!message) return res.status(400).json({ error: 'Le message est requis.' });
  if (message.length > MAX_COMM_MESSAGE_LENGTH) {
    return res.status(400).json({ error: `Le message ne doit pas dépasser ${MAX_COMM_MESSAGE_LENGTH} caractères.` });
  }
  if (!startsAt || !endsAt || !isValidDateRange(startsAt, endsAt)) {
    return res.status(400).json({ error: 'Dates de validité invalides (la fin doit être après le début).' });
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const { rows } = await client.query(
      `INSERT INTO comm_messages (message, starts_at, ends_at, visible_when_logged_out)
       VALUES ($1,$2,$3,$4)
       RETURNING id, message, starts_at, ends_at, visible_when_logged_out`,
      [message, startsAt, endsAt, visibleWhenLoggedOut]
    );
    const row = rows[0];
    for (const uid of userIds) {
      await client.query(
        'INSERT INTO comm_message_users (message_id, user_id) VALUES ($1,$2) ON CONFLICT DO NOTHING',
        [row.id, uid]
      );
    }
    await client.query('COMMIT');
    res.status(201).json({ message: row });
  } catch (e) {
    await client.query('ROLLBACK');
    throw e;
  } finally {
    client.release();
  }
}));

router.patch('/comm-messages/:id', asyncHandler(async (req, res) => {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');

    const fields = [];
    const values = [];
    let i = 1;

    if (req.body.message !== undefined) {
      const message = String(req.body.message).trim();
      if (!message) { await client.query('ROLLBACK'); return res.status(400).json({ error: 'Le message est requis.' }); }
      if (message.length > MAX_COMM_MESSAGE_LENGTH) {
        await client.query('ROLLBACK');
        return res.status(400).json({ error: `Le message ne doit pas dépasser ${MAX_COMM_MESSAGE_LENGTH} caractères.` });
      }
      fields.push(`message = $${i++}`);
      values.push(message);
    }
    if (req.body.startsAt !== undefined) { fields.push(`starts_at = $${i++}`); values.push(req.body.startsAt); }
    if (req.body.endsAt !== undefined) { fields.push(`ends_at = $${i++}`); values.push(req.body.endsAt); }
    if (req.body.visibleWhenLoggedOut !== undefined) {
      fields.push(`visible_when_logged_out = $${i++}`);
      values.push(Boolean(req.body.visibleWhenLoggedOut));
    }

    let row;
    if (fields.length) {
      fields.push('updated_at = now()');
      values.push(req.params.id);
      const { rows } = await client.query(
        `UPDATE comm_messages SET ${fields.join(', ')} WHERE id = $${i} RETURNING id, message, starts_at, ends_at, visible_when_logged_out`,
        values
      );
      row = rows[0];
    } else {
      const { rows } = await client.query(
        'SELECT id, message, starts_at, ends_at, visible_when_logged_out FROM comm_messages WHERE id = $1',
        [req.params.id]
      );
      row = rows[0];
    }

    if (!row) {
      await client.query('ROLLBACK');
      return res.status(404).json({ error: 'Message introuvable.' });
    }
    if (!isValidDateRange(row.starts_at, row.ends_at)) {
      await client.query('ROLLBACK');
      return res.status(400).json({ error: 'Dates de validité invalides (la fin doit être après le début).' });
    }

    if (Array.isArray(req.body.userIds)) {
      await client.query('DELETE FROM comm_message_users WHERE message_id = $1', [row.id]);
      for (const uid of req.body.userIds) {
        await client.query(
          'INSERT INTO comm_message_users (message_id, user_id) VALUES ($1,$2) ON CONFLICT DO NOTHING',
          [row.id, uid]
        );
      }
    }

    await client.query('COMMIT');
    res.json({ message: row });
  } catch (e) {
    await client.query('ROLLBACK');
    throw e;
  } finally {
    client.release();
  }
}));

router.delete('/comm-messages/:id', asyncHandler(async (req, res) => {
  await pool.query('DELETE FROM comm_messages WHERE id = $1', [req.params.id]);
  res.json({ ok: true });
}));

router.get('/sms-credits', asyncHandler(async (req, res) => {
  try {
    const credits = await getRemainingCredits();
    res.json({ credits });
  } catch (e) {
    res.status(502).json({ error: `Impossible de récupérer les crédits SMS auprès d'OVHcloud : ${e.message}` });
  }
}));

router.get('/sms-pack-prices', asyncHandler(async (req, res) => {
  try {
    const packs = await getCreditPackPrices();
    res.json({ packs });
  } catch (e) {
    res.status(502).json({ error: `Impossible de récupérer les tarifs des packs SMS auprès d'OVHcloud : ${e.message}` });
  }
}));

router.get('/invoices', asyncHandler(async (req, res) => {
  try {
    const invoices = await getInvoices();
    res.json({ invoices });
  } catch (e) {
    console.error('Erreur /admin/invoices :', e);
    res.status(502).json({ error: `Impossible de récupérer les factures auprès d'OVHcloud : ${e.message}` });
  }
}));

router.get('/logs', asyncHandler(async (req, res) => {
  const { rows } = await pool.query(
    'SELECT id, user_name, user_code, receiver_name, action, status, ip_address, created_at FROM access_logs ORDER BY created_at DESC LIMIT 200'
  );
  res.json({ logs: rows });
}));

router.delete('/logs', asyncHandler(async (req, res) => {
  await pool.query('DELETE FROM access_logs');
  res.json({ ok: true });
}));

module.exports = router;
